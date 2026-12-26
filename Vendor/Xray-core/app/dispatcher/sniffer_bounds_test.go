package dispatcher

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

// drain reads r to its end and returns every byte it gave.
func drain(t *testing.T, r buf.Reader) []byte {
	t.Helper()
	var drained []byte
	for {
		mb, err := r.ReadMultiBuffer()
		for _, b := range mb {
			drained = append(drained, b.Bytes()...)
			b.Release()
		}
		if err == io.EOF {
			return drained
		}
		if err != nil {
			t.Fatalf("unexpected read error: %v", err)
		}
	}
}

func TestCachedReaderHardCapAt64KiB(t *testing.T) {
	reads := make([]scriptedRead, 16)
	var expected []byte
	for i := range reads {
		chunk := bytes.Repeat([]byte{byte(i + 1)}, 8192)
		reads[i].mb = buf.MergeBytes(nil, chunk)
		expected = append(expected, chunk...)
	}
	cReader := &cachedReader{reader: &scriptedTimeoutReader{reads: reads}}
	payload := buf.NewWithSize(32767)
	defer payload.Release()

	hitCap := false
	for i := 0; i < 16; i++ {
		if err := cReader.Cache(payload, time.Second); err == errSniffingTimeout {
			hitCap = true
			break
		}
	}
	if !hitCap {
		t.Fatal("expected cachedReader.Cache to stop at maxSniffCacheBytes")
	}
	if got := cReader.cache.Len(); got > maxSniffCacheBytes {
		t.Fatalf("cacheLen = %d, want <= %d", got, maxSniffCacheBytes)
	}
	// The cached prefix comes first, then what the source still holds.
	if replayed := drain(t, cReader); !bytes.Equal(replayed, expected) {
		t.Fatalf("replayed %d bytes != expected %d bytes", len(replayed), len(expected))
	}
}

type scriptedRead struct {
	mb  buf.MultiBuffer
	err error
}

type scriptedTimeoutReader struct {
	reads []scriptedRead
	idx   int
}

func (r *scriptedTimeoutReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.idx >= len(r.reads) {
		return nil, io.EOF
	}
	res := r.reads[r.idx]
	r.idx++
	return res.mb, res.err
}

func (r *scriptedTimeoutReader) ReadMultiBufferTimeout(_ time.Duration) (buf.MultiBuffer, error) {
	return r.ReadMultiBuffer()
}

func TestCachedReaderBoundsSingleOversizedBatchAndPreservesExactOrder(t *testing.T) {
	// Test both (a) 32x8 KiB MultiBuffer batch and (b) single 128 KiB Buffer spanning the 64 KiB cap.
	for _, tc := range []struct {
		name  string
		build func() (buf.MultiBuffer, []byte)
	}{
		{
			name: "multi-buffer-256KiB",
			build: func() (buf.MultiBuffer, []byte) {
				var mb buf.MultiBuffer
				var full bytes.Buffer
				for i := range 32 {
					b := buf.New()
					data := bytes.Repeat([]byte{byte(i + 1)}, 8192)
					_, _ = b.Write(data)
					mb = append(mb, b)
					full.Write(data)
				}
				return mb, full.Bytes()
			},
		},
		{
			name: "single-buffer-128KiB",
			build: func() (buf.MultiBuffer, []byte) {
				raw := make([]byte, 128*1024)
				for i := range raw {
					raw[i] = byte(i*31 + 7)
				}
				b := buf.NewWithSize(int32(len(raw)))
				copy(b.Extend(int32(len(raw))), raw)
				return buf.MultiBuffer{b}, raw
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mb, expected := tc.build()
			cReader := &cachedReader{reader: &scriptedTimeoutReader{reads: []scriptedRead{{mb: mb, err: nil}}}}
			payload := buf.NewWithSize(32767)
			defer payload.Release()

			if err := cReader.Cache(payload, time.Second); err != nil {
				t.Fatalf("first Cache error: %v", err)
			}
			if got := cReader.cache.Len(); got != maxSniffCacheBytes {
				t.Fatalf("cacheLen = %d, want exact cap %d", got, maxSniffCacheBytes)
			}
			if !cReader.sniffCapped() {
				t.Fatal("expected sniffCapped() == true after oversized batch")
			}
			if err := cReader.Cache(payload, time.Second); err != errSniffingTimeout {
				t.Fatalf("second Cache err = %v, want errSniffingTimeout", err)
			}

			if replayed := drain(t, cReader); !bytes.Equal(replayed, expected) {
				t.Fatalf("replayed %d bytes != expected %d bytes", len(replayed), len(expected))
			}
		})
	}
}

func TestCachedReaderConsumesNonEmptyDataWithEOFBeforeSurfacingEOF(t *testing.T) {
	// 1. Sniffable HTTP request returned alongside io.EOF in one read: sniffer must see
	// the payload AND dispatch must still receive all bytes followed by io.EOF.
	httpReq := []byte("GET / HTTP/1.1\r\nHost: eof.example.test\r\n\r\n")
	b := buf.New()
	_, _ = b.Write(httpReq)
	cReader := &cachedReader{reader: &scriptedTimeoutReader{
		reads: []scriptedRead{{mb: buf.MultiBuffer{b}, err: io.EOF}},
	}}

	ctx := context.WithValue(context.Background(), core.XrayKey(1), &core.Instance{})
	ctx = session.ContextWithContent(ctx, &session.Content{
		SniffingRequest: session.SniffingRequest{
			Enabled:                        true,
			OverrideDestinationForProtocol: []string{"http"},
		},
	})
	res, err := sniffer(ctx, cReader, false, net.TCPDestination(net.LocalHostIP, 80))
	if err != nil {
		t.Fatalf("sniffer failed on data+EOF read: %v", err)
	}
	if res.Domain() != "eof.example.test" {
		t.Fatalf("sniffed domain = %q, want eof.example.test", res.Domain())
	}

	if replayed := drain(t, cReader); !bytes.Equal(replayed, httpReq) {
		t.Fatalf("replayed %q, want %q", replayed, httpReq)
	}

	// 2. Non-matching short payload returned alongside io.EOF: bytes must NOT be lost.
	short := []byte("final-bytes-with-eof")
	b2 := buf.New()
	_, _ = b2.Write(short)
	cReader2 := &cachedReader{reader: &scriptedTimeoutReader{
		reads: []scriptedRead{{mb: buf.MultiBuffer{b2}, err: io.EOF}},
	}}
	_, _ = sniffer(ctx, cReader2, false, net.TCPDestination(net.LocalHostIP, 80))

	if replayed := drain(t, cReader2); !bytes.Equal(replayed, short) {
		t.Fatalf("short data+EOF replayed %q, want %q", replayed, short)
	}
}
