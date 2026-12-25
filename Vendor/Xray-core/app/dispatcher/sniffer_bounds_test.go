package dispatcher

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

type chunkedTimeoutReader struct {
	chunks [][]byte
	idx    int
}

func (r *chunkedTimeoutReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.idx >= len(r.chunks) {
		return nil, io.EOF
	}
	data := r.chunks[r.idx]
	r.idx++
	b := buf.New()
	_, _ = b.Write(data)
	return buf.MultiBuffer{b}, nil
}

func (r *chunkedTimeoutReader) ReadMultiBufferTimeout(_ time.Duration) (buf.MultiBuffer, error) {
	return r.ReadMultiBuffer()
}

func TestSnifferBoundsCachedBytesAndPreservesDataForDispatch(t *testing.T) {
	// Build a fragmented TLS ClientHello claiming 16000 bytes (valid RFC 8446 record)
	// followed by many chunks totaling > 128 KiB to ensure sniffer stops once payload/cache caps are reached.
	first := make([]byte, 8192)
	first[0] = 0x16
	first[1] = 0x03
	first[2] = 0x01
	binary.BigEndian.PutUint16(first[3:5], 16000)
	first[5] = 0x01
	for i := 6; i < len(first); i++ {
		first[i] = byte(i)
	}

	var chunks [][]byte
	chunks = append(chunks, first)
	for c := 1; c < 20; c++ {
		chunk := bytes.Repeat([]byte{byte(c)}, 8192)
		chunks = append(chunks, chunk)
	}

	tr := &chunkedTimeoutReader{chunks: chunks}
	cReader := &cachedReader{reader: tr}

	ctx := context.WithValue(context.Background(), core.XrayKey(1), &core.Instance{})
	ctx = session.ContextWithContent(ctx, &session.Content{
		SniffingRequest: session.SniffingRequest{
			Enabled:                        true,
			OverrideDestinationForProtocol: []string{"tls"},
		},
	})
	dest := net.TCPDestination(net.LocalHostIP, 443)

	_, err := sniffer(ctx, cReader, false, dest)
	if err == nil {
		t.Fatal("expected sniffer to stop without matching an incomplete/malformed ClientHello")
	}

	// Cached bytes must stay bounded (<= maxSniffCacheBytes + 1 chunk read).
	if got := cReader.cache.Len(); got > maxSniffCacheBytes+8192 {
		t.Fatalf("cReader cached %d bytes, exceeded cap %d", got, maxSniffCacheBytes)
	}

	// Draining cReader must deliver every single byte from the stream in order with zero loss.
	var replayed bytes.Buffer
	for {
		mb, err := cReader.ReadMultiBuffer()
		for _, b := range mb {
			replayed.Write(b.Bytes())
			b.Release()
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("unexpected read error: %v", err)
		}
	}

	var expected bytes.Buffer
	for _, ch := range chunks {
		expected.Write(ch)
	}
	if !bytes.Equal(replayed.Bytes(), expected.Bytes()) {
		t.Fatalf("replayed %d bytes != expected %d bytes", replayed.Len(), expected.Len())
	}
}

func TestCachedReaderHardCapAt64KiB(t *testing.T) {
	chunk := bytes.Repeat([]byte{'A'}, 8192)
	chunks := make([][]byte, 16)
	for i := range chunks {
		chunks[i] = chunk
	}
	cReader := &cachedReader{reader: &chunkedTimeoutReader{chunks: chunks}}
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

			var replayed bytes.Buffer
			for {
				gotMB, err := cReader.ReadMultiBuffer()
				for _, b := range gotMB {
					replayed.Write(b.Bytes())
					b.Release()
				}
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("unexpected ReadMultiBuffer error: %v", err)
				}
			}
			if !bytes.Equal(replayed.Bytes(), expected) {
				t.Fatalf("replayed %d bytes != expected %d bytes", replayed.Len(), len(expected))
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

	var replayed bytes.Buffer
	sawEOF := false
	for {
		mb, err := cReader.ReadMultiBuffer()
		for _, chunk := range mb {
			replayed.Write(chunk.Bytes())
			chunk.Release()
		}
		if err == io.EOF {
			sawEOF = true
			break
		}
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if !sawEOF {
		t.Fatal("expected io.EOF after draining cached bytes")
	}
	if !bytes.Equal(replayed.Bytes(), httpReq) {
		t.Fatalf("replayed %q, want %q", replayed.Bytes(), httpReq)
	}

	// 2. Non-matching short payload returned alongside io.EOF: bytes must NOT be lost.
	short := []byte("final-bytes-with-eof")
	b2 := buf.New()
	_, _ = b2.Write(short)
	cReader2 := &cachedReader{reader: &scriptedTimeoutReader{
		reads: []scriptedRead{{mb: buf.MultiBuffer{b2}, err: io.EOF}},
	}}
	_, _ = sniffer(ctx, cReader2, false, net.TCPDestination(net.LocalHostIP, 80))

	var replayed2 bytes.Buffer
	sawEOF2 := false
	for {
		mb, err := cReader2.ReadMultiBuffer()
		for _, chunk := range mb {
			replayed2.Write(chunk.Bytes())
			chunk.Release()
		}
		if err == io.EOF {
			sawEOF2 = true
			break
		}
		if err != nil {
			t.Fatalf("unexpected error on short data+EOF: %v", err)
		}
	}
	if !sawEOF2 || !bytes.Equal(replayed2.Bytes(), short) {
		t.Fatalf("short data+EOF replayed %q (eof=%v), want %q (eof=true)", replayed2.Bytes(), sawEOF2, short)
	}
}
