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
