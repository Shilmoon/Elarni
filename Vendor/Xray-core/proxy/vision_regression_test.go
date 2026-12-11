package proxy

import (
	"bytes"
	"context"
	"math"
	"runtime"
	"sync"
	"testing"
	"time"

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

type blockingSecondRead struct {
	first   []byte
	reads   int
	release chan struct{}
}

func (r *blockingSecondRead) Read(p []byte) (int, error) {
	r.reads++
	if r.reads == 1 {
		return copy(p, r.first), nil
	}
	<-r.release
	return 0, bytes.ErrTooLarge
}

// Steady-state Vision must not read ahead into rawInput ciphertext (e.g. a >=4096 B padded empty TLS 1.3 record).
func TestVisionReaderDoesNotReadAheadIntoCiphertext(t *testing.T) {
	ts := NewTrafficState(make([]byte, 16))
	ts.NumberOfPacketToFilter = 0
	ts.Outbound.WithinPaddingBuffers = false
	want := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	in := bytes.NewReader(nil)
	raw := bytes.NewBuffer([]byte{0x17, 0x03, 0x03, 0x10, 0x00})
	raw.Write(make([]byte, 4096))
	release := make(chan struct{})
	defer close(release)
	src := &blockingSecondRead{first: want, release: release}
	vr := NewVisionReader(&buf.SingleReader{Reader: src}, ts, false, context.Background(), nil, in, &raw, nil)
	vr.canBatchTLS = true
	type result struct {
		mb  buf.MultiBuffer
		err error
	}
	ch := make(chan result, 1)
	go func() { mb, err := vr.ReadMultiBuffer(); ch <- result{mb, err} }()
	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatalf("ReadMultiBuffer error: %v", res.err)
		}
		defer buf.ReleaseMulti(res.mb)
		if got := res.mb.String(); got != string(want) || src.reads != 1 || raw.Len() != 4101 {
			t.Fatalf("got %q reads=%d rawLen=%d, want %q 1 4101", got, src.reads, raw.Len(), string(want))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadMultiBuffer blocked reading ahead into rawInput ciphertext")
	}
}

func TestVisionReaderBatchesBufferedTLSWithoutBlocking(t *testing.T) {
	ts := NewTrafficState(make([]byte, 16))
	ts.NumberOfPacketToFilter = 0
	ts.Outbound.WithinPaddingBuffers = false

	// Simulate an already-decrypted 16 KiB TLS record sitting in input (2 x 8 KiB)
	// plus a buffered record in rawInput (must stop once input drains).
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
	// only Windows grows rawInput before the underlying TLS read.
	before := raw.Cap()
	nextIn := bytes.NewReader(bytes.Repeat([]byte("b"), buf.Size))
	vr.Reader = &buf.SingleReader{Reader: nextIn}
	mb3, err := vr.ReadMultiBuffer()
	if err != nil {
		t.Fatalf("third ReadMultiBuffer error: %v", err)
	}
	buf.ReleaseMulti(mb3)
	if runtime.GOOS == "windows" {
		if raw.Cap() < visionRawInputBulkCap {
			t.Fatalf("rawInput cap = %d, want >= %d after bulk threshold with empty input", raw.Cap(), visionRawInputBulkCap)
		}
	} else if raw.Cap() != before {
		t.Fatalf("rawInput grew on %s from %d to %d bytes", runtime.GOOS, before, raw.Cap())
	}
	if raw.Len() != 24 {
		t.Fatalf("rawInput contents altered across Grow: len=%d", raw.Len())
	}
}
