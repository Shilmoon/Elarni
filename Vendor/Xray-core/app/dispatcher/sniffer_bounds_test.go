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
	if got := cReader.cacheLen(); got > maxSniffCacheBytes+8192 {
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
	if got := cReader.cacheLen(); got > maxSniffCacheBytes {
		t.Fatalf("cacheLen = %d, want <= %d", got, maxSniffCacheBytes)
	}
}
