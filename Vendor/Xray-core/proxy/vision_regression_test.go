package proxy

import (
	"bytes"
	"context"
	"math"
	"sync"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

func TestXtlsPaddingHandlesEdgeTestSeedsWithoutPanic(t *testing.T) {
	seeds := [][]uint32{
		nil,
		{900},
		{900, 0, 0, 0},
		{900, 1, 1, 1},
		{900, 0, 10, 0},
		{math.MaxUint32, math.MaxUint32, math.MaxUint32, math.MaxUint32},
	}
	for _, seed := range seeds {
		for _, longPad := range []bool{false, true} {
			b := buf.New()
			_, _ = b.Write([]byte("hello"))
			uuid := make([]byte, 16)
			out := XtlsPadding(b, 0, &uuid, longPad, context.Background(), seed)
			if out == nil {
				t.Fatalf("XtlsPadding returned nil for seed=%v longPad=%v", seed, longPad)
			}
			out.Release()
		}
	}
}

func TestXtlsFilterTlsRejectsOverflowingSessionIDWithoutPanic(t *testing.T) {
	ts := NewTrafficState(make([]byte, 16))
	b := buf.New()
	defer b.Release()

	// Construct an 80-byte TLS ServerHello with session_id_len = 255 (overflows 43+255+3 > 80).
	data := make([]byte, 80)
	copy(data[0:3], TlsServerHandShakeStart)
	data[3] = 0x00
	data[4] = byte(len(data) - 5)
	data[5] = TlsHandshakeTypeServerHello
	data[43] = 255
	_, _ = b.Write(data)

	XtlsFilterTls(buf.MultiBuffer{b}, ts, context.Background())
	if ts.Cipher != 0 {
		t.Fatalf("expected Cipher to remain 0 on overflowing sessionIdLen, got 0x%x", ts.Cipher)
	}
}

func TestTrafficStateConcurrentFilterAndReadNoRace(t *testing.T) {
	ts := NewTrafficState(make([]byte, 16))
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			b := buf.New()
			_, _ = b.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x00, 0x00})
			XtlsFilterTls(buf.MultiBuffer{b}, ts, context.Background())
			b.Release()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_ = ts.needFilter()
			_, _, _, _ = ts.snapshotFilterState()
		}
	}()
	wg.Wait()
}

type staticMultiBufferReader struct {
	mb buf.MultiBuffer
}

func (r *staticMultiBufferReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb := r.mb
	r.mb = nil
	return mb, nil
}

func TestVisionReaderHandlesEmptyUnpaddedBlockCleanly(t *testing.T) {
	uuid := bytes.Repeat([]byte{0x42}, 16)
	ts := NewTrafficState(uuid)
	b := buf.New()
	_, _ = b.Write(uuid)
	// Command=0 (continue), contentLen=0, paddingLen=4 + 4 zero bytes.
	_, _ = b.Write([]byte{0x00, 0x00, 0x00, 0x00, 0x04, 0, 0, 0, 0})

	vr := NewVisionReader(&staticMultiBufferReader{mb: buf.MultiBuffer{b}}, ts, false, context.Background(), nil, nil, nil, nil)
	out, err := vr.ReadMultiBuffer()
	if err != nil {
		t.Fatalf("ReadMultiBuffer error: %v", err)
	}
	if len(out) != 0 {
		buf.ReleaseMulti(out)
		t.Fatalf("expected empty MultiBuffer for padding-only block, got %d buffers", len(out))
	}
}

func TestHasCompleteTLSAppRecord(t *testing.T) {
	makeRec := func(typ, v1, v2 byte, payloadLen, actualLen int) []byte {
		b := make([]byte, 5+actualLen)
		b[0], b[1], b[2] = typ, v1, v2
		b[3], b[4] = byte(payloadLen>>8), byte(payloadLen)
		return b
	}
	if !hasCompleteTLSAppRecord(makeRec(0x17, 0x03, 0x03, 16401, 16401)) {
		t.Fatal("expected complete 16 KiB TLS app-data record to match")
	}
	if !hasCompleteTLSAppRecord(makeRec(0x17, 0x03, 0x03, 4096, 4096)) {
		t.Fatal("expected complete 4 KiB TLS app-data record to match")
	}
	if hasCompleteTLSAppRecord(makeRec(0x17, 0x03, 0x03, 16401, 16400)) {
		t.Fatal("incomplete TLS record must not match")
	}
	if hasCompleteTLSAppRecord(makeRec(0x17, 0x03, 0x03, 19, 19)) {
		t.Fatal("small TLS 1.3 record (CloseNotify/NewSessionTicket) must not trigger speculative read")
	}
	if hasCompleteTLSAppRecord(makeRec(0x16, 0x03, 0x03, 8192, 8192)) {
		t.Fatal("non-application-data TLS record must not match")
	}
	if hasCompleteTLSAppRecord(makeRec(0x17, 0x03, 0x01, 8192, 8192)) {
		t.Fatal("non-TLS-1.2/1.3 record header must not match")
	}
	if hasCompleteTLSAppRecord([]byte{0x17, 0x03, 0x03}) {
		t.Fatal("truncated header must not match")
	}
}

func TestVisionReaderBatchesBufferedTLSWithoutBlocking(t *testing.T) {
	ts := NewTrafficState(make([]byte, 16))
	ts.NumberOfPacketToFilter = 0
	ts.Outbound.WithinPaddingBuffers = false

	// Simulate an already-decrypted 16 KiB TLS record sitting in input (2 x 8 KiB)
	// plus one small non-bulk record in rawInput (must stop before reading it).
	decrypted := bytes.Repeat([]byte("z"), 2*buf.Size)
	in := bytes.NewReader(decrypted)
	raw := bytes.NewBuffer([]byte{0x17, 0x03, 0x03, 0x00, 0x13}) // 19-byte alert header
	raw.Write(make([]byte, 19))

	reader := &buf.SingleReader{Reader: in}
	vr := NewVisionReader(reader, ts, false, context.Background(), nil, in, &raw, nil)
	vr.canBatchTLS = true // enable batching directly for unit test without full TLS handshake

	mb, err := vr.ReadMultiBuffer()
	if err != nil {
		t.Fatalf("ReadMultiBuffer error: %v", err)
	}
	defer buf.ReleaseMulti(mb)
	if len(mb) != 2 || int(mb.Len()) != 2*buf.Size {
		t.Fatalf("got %d buffers (%d bytes), want 2 buffers (%d bytes)", len(mb), mb.Len(), 2*buf.Size)
	}
	// Below visionRawInputThreshold (and while input was non-empty), rawInput must NOT grow.
	if raw.Cap() >= visionRawInputBulkCap {
		t.Fatalf("rawInput grew prematurely: cap=%d", raw.Cap())
	}
	if raw.Len() != 24 {
		t.Fatalf("rawInput small record was unexpectedly consumed: len=%d", raw.Len())
	}

	// Even past visionRawInputThreshold, rawInput must NOT grow while input still aliases it.
	vr.steadyBytes = visionRawInputThreshold
	in.Reset(bytes.Repeat([]byte("a"), buf.Size))
	mb2, err := vr.ReadMultiBuffer()
	if err != nil {
		t.Fatalf("second ReadMultiBuffer error: %v", err)
	}
	buf.ReleaseMulti(mb2)
	if raw.Cap() >= visionRawInputBulkCap {
		t.Fatalf("rawInput grew while input was non-empty: cap=%d", raw.Cap())
	}

	// Once input is drained (in.Len() == 0) and steadyBytes >= visionRawInputThreshold,
	// the next read grows rawInput safely before the underlying TLS read.
	nextIn := bytes.NewReader(bytes.Repeat([]byte("b"), buf.Size))
	vr.Reader = &buf.SingleReader{Reader: nextIn}
	mb3, err := vr.ReadMultiBuffer()
	if err != nil {
		t.Fatalf("third ReadMultiBuffer error: %v", err)
	}
	buf.ReleaseMulti(mb3)
	if raw.Cap() < visionRawInputBulkCap {
		t.Fatalf("rawInput cap = %d, want >= %d after bulk threshold with empty input", raw.Cap(), visionRawInputBulkCap)
	}
	if raw.Len() != 24 {
		t.Fatalf("rawInput contents altered across Grow: len=%d", raw.Len())
	}
}
