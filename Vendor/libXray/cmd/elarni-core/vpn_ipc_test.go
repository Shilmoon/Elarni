package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/libxray/xray"
)

// pausedWriter is a helper's input that stops before the second write, a command's first geofile.
type pausedWriter struct {
	io.Writer
	writes         atomic.Int32
	paused, resume chan struct{}
}

func newPausedWriter(to io.Writer) *pausedWriter {
	return &pausedWriter{Writer: to, paused: make(chan struct{}), resume: make(chan struct{})}
}

func (w *pausedWriter) Write(data []byte) (int, error) {
	if w.writes.Add(1) == 2 {
		close(w.paused)
		<-w.resume
	}
	return w.Writer.Write(data)
}

func (w *pausedWriter) Close() error { return nil }

// quitBetween calls platformRelease while a start is written up to its first geofile, then lets the start go on.
// The release comes after the whole start, or, without a lock, now.
func (w *pausedWriter) quitBetween() (released <-chan struct{}) {
	<-w.paused
	done := make(chan struct{})
	go func() { platformRelease(); close(done) }()
	select {
	case <-done:
	case <-time.After(100 * time.Millisecond):
	}
	close(w.resume)
	return done
}

func makeRawFrame(t testing.TB, length uint32, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, length); err != nil {
		t.Fatal(err)
	}
	buf.Write(body)
	return buf.Bytes()
}

type errAfterReader struct {
	prefix []byte
	err    error
}

func (r *errAfterReader) Read(p []byte) (int, error) {
	if len(r.prefix) > 0 {
		n := copy(p, r.prefix)
		r.prefix = r.prefix[n:]
		return n, nil
	}
	return 0, r.err
}

type failingWriter struct {
	err     error
	written int
}

func (w *failingWriter) Write(p []byte) (int, error) {
	w.written += len(p)
	return 0, w.err
}

func TestVPNRequestFailoverAbsentNullAndPresent(t *testing.T) {
	absentJSON := `{"configJSON":"{}"}`
	nullJSON := `{"configJSON":"{}","failover":null}`
	presentJSON := `{"configJSON":"{}","failover":{"balancer":"elarni-failover","members":["a","b"],"targets":[{"url":"http://probe.test/"}]}}`

	absentReq, err := decodeVPNRequest(json.RawMessage(absentJSON))
	if err != nil || absentReq.Failover != nil {
		t.Fatalf("absent failover: req=%+v err=%v", absentReq, err)
	}
	nullReq, err := decodeVPNRequest(json.RawMessage(nullJSON))
	if err != nil || nullReq.Failover != nil {
		t.Fatalf("null failover: req=%+v err=%v", nullReq, err)
	}
	presentReq, err := decodeVPNRequest(json.RawMessage(presentJSON))
	if err != nil || presentReq.Failover == nil || presentReq.Failover.Balancer != "elarni-failover" ||
		!reflect.DeepEqual(presentReq.Failover.Members, []string{"a", "b"}) ||
		len(presentReq.Failover.Targets) != 1 || presentReq.Failover.Targets[0].URL != "http://probe.test/" {
		t.Fatalf("present failover: req=%+v err=%v", presentReq, err)
	}

	// Reload sameSession: absent and explicit null are equivalent; nil vs non-nil requires restart.
	strip := func(r *vpnRequest) { r.Config, r.ReuseSession = "", false }
	if !sameSession(absentReq, nullReq, strip) {
		t.Fatal("absent and explicit null failover should share a reload session")
	}
	if sameSession(absentReq, presentReq, strip) || sameSession(presentReq, nullReq, strip) {
		t.Fatal("nil vs non-null failover must require a restart on reload")
	}

	// Malformed or unknown fields inside failover are rejected strictly.
	for _, bad := range []string{
		`{"configJSON":"{}","failover":"invalid"}`,
		`{"configJSON":"{}","failover":{"balancer":"b","unknown":true}}`,
	} {
		if _, err := decodeVPNRequest(json.RawMessage(bad)); err == nil || err.Error() != "invalid_vpn_request" {
			t.Fatalf("bad failover %s: got %v, want invalid_vpn_request", bad, err)
		}
	}
}

func TestVPNIPCFramingRejectsEmptyOversizedTruncatedUnknownAndTrailing(t *testing.T) {
	t.Run("empty and oversized lengths rejected without reading body", func(t *testing.T) {
		sentinelIO := errors.New("unexpected body read")
		for _, length := range []uint32{0, maxMessage + 1, 0xffffffff} {
			var header [4]byte
			binary.LittleEndian.PutUint32(header[:], length)
			reader := &errAfterReader{prefix: header[:], err: sentinelIO}
			var reply vpnReplyBase
			err := readIPCFrame(reader, &reply)
			if !errors.Is(err, errInvalidIPCFrame) {
				t.Fatalf("length %#x: got %v, want errInvalidIPCFrame", length, err)
			}
		}
	})

	t.Run("incremental read avoids upfront allocation on truncated maxMessage frame", func(t *testing.T) {
		frame := makeRawFrame(t, maxMessage, []byte(`{"r"`))
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range 8 {
			var reply vpnReplyBase
			err := readIPCFrame(bytes.NewReader(frame), &reply)
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("truncated maxMessage frame: got %v, want io.ErrUnexpectedEOF", err)
			}
		}
		runtime.ReadMemStats(&after)
		// 8 × 16 MiB pre-allocations would exceed 128 MiB; incremental reads of 4 bytes stay tiny.
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 4*1024*1024 {
			t.Fatalf("incremental read allocated %d bytes for 8×4B truncated maxMessage frames", allocated)
		}
	})

	t.Run("clean EOF and truncated headers and truncated body", func(t *testing.T) {
		var reply vpnReplyBase
		if err := readIPCFrame(bytes.NewReader(nil), &reply); !errors.Is(err, io.EOF) {
			t.Fatalf("empty stream: got %v, want io.EOF", err)
		}
		for _, n := range []int{1, 2, 3} {
			if err := readIPCFrame(bytes.NewReader(make([]byte, n)), &reply); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("truncated %d-byte header: got %v, want io.ErrUnexpectedEOF", n, err)
			}
		}
		truncatedBody := makeRawFrame(t, 32, []byte(`{"ready":t`))
		if err := readIPCFrame(bytes.NewReader(truncatedBody), &reply); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("truncated body: got %v, want io.ErrUnexpectedEOF", err)
		}
	})

	t.Run("reader IO errors propagate raw", func(t *testing.T) {
		headerErr := errors.New("header_io_failure")
		var reply vpnReplyBase
		if err := readIPCFrame(&errAfterReader{err: headerErr}, &reply); !errors.Is(err, headerErr) {
			t.Fatalf("header IO error: got %v, want %v", err, headerErr)
		}
		bodyErr := errors.New("body_io_failure")
		var header [4]byte
		binary.LittleEndian.PutUint32(header[:], 16)
		if err := readIPCFrame(&errAfterReader{prefix: append(header[:], `{"re`...), err: bodyErr}, &reply); !errors.Is(err, bodyErr) {
			t.Fatalf("body IO error: got %v, want %v", err, bodyErr)
		}
	})

	t.Run("unknown fields, malformed JSON, whitespace-only, and trailing tokens rejected", func(t *testing.T) {
		badPayloads := []string{
			`{"ready":true,"extra":true}`,
			`{"ready":true} {"ready":false}`,
			`{"ready":true} null`,
			`{"ready":true} garbage`,
			`{"ready":"not-a-bool"}`,
			`   `,
			`{`,
		}
		for _, raw := range badPayloads {
			var reply vpnReplyBase
			err := readIPCFrame(bytes.NewReader(makeRawFrame(t, uint32(len(raw)), []byte(raw))), &reply)
			if !errors.Is(err, errInvalidIPCFrame) {
				t.Fatalf("payload %q: got %v, want errInvalidIPCFrame", raw, err)
			}
		}
		// Trailing whitespace after a single valid object is allowed.
		raw := "{\"ready\":true}\n  "
		var reply vpnReplyBase
		if err := readIPCFrame(bytes.NewReader(makeRawFrame(t, uint32(len(raw)), []byte(raw))), &reply); err != nil || !reply.Ready {
			t.Fatalf("trailing whitespace payload failed: reply=%+v err=%v", reply, err)
		}
	})

	t.Run("oversized, unmarshalable, exact-limit, and failing writes", func(t *testing.T) {
		var dst bytes.Buffer
		oversized := vpnRequest{Config: strings.Repeat("a", maxMessage)}
		if err := writeIPCFrame(&dst, oversized); !errors.Is(err, errInvalidIPCFrame) || dst.Len() != 0 {
			t.Fatalf("oversized write: err=%v written=%d", err, dst.Len())
		}
		if err := writeIPCFrame(&dst, make(chan int)); !errors.Is(err, errInvalidIPCFrame) || dst.Len() != 0 {
			t.Fatalf("unmarshalable write: err=%v written=%d", err, dst.Len())
		}
		// Exact maxMessage payload succeeds and round-trips.
		overhead, err := json.Marshal(vpnReplyBase{})
		if err != nil {
			t.Fatal(err)
		}
		// Add `"adapter":"..."` overhead: `,"adapter":""` is 13 bytes.
		exactAdapter := strings.Repeat("x", maxMessage-len(overhead)-len(`,"adapter":""`))
		exactReply := vpnReplyBase{Adapter: exactAdapter}
		encodedExact, err := json.Marshal(exactReply)
		if err != nil || len(encodedExact) != maxMessage {
			t.Fatalf("exact test fixture length %d, want %d (%v)", len(encodedExact), maxMessage, err)
		}
		var exactWire bytes.Buffer
		if err := writeIPCFrame(&exactWire, exactReply); err != nil {
			t.Fatalf("exact maxMessage write failed: %v", err)
		}
		var decodedExact vpnReplyBase
		if err := readIPCFrame(&exactWire, &decodedExact); err != nil || decodedExact.Adapter != exactAdapter {
			t.Fatalf("exact maxMessage read failed: err=%v len=%d", err, len(decodedExact.Adapter))
		}
		writeErr := errors.New("broken_pipe")
		fw := &failingWriter{err: writeErr}
		if err := writeIPCFrame(fw, vpnReplyBase{Ready: true}); !errors.Is(err, writeErr) {
			t.Fatalf("failing writer: got %v, want %v", err, writeErr)
		}
	})
}

func TestDecodeVPNRequestBoundsValidation(t *testing.T) {
	prevLevel := xray.LogLevel()
	t.Cleanup(func() { _ = xray.SetLogLevel(prevLevel) })

	for _, okPayload := range []string{
		`{"configJSON":"{}","memoryLimitMB":0,"tcpMaxConnections":0,"udpMaxConnections":0,"logLevel":""}`,
		`{"configJSON":"{}","memoryLimitMB":4096,"tcpMaxConnections":4096,"udpMaxConnections":4096,"logLevel":"warning"}`,
	} {
		if _, err := decodeVPNRequest(json.RawMessage(okPayload)); err != nil {
			t.Fatalf("valid payload %s rejected: %v", okPayload, err)
		}
	}

	for _, badPayload := range []string{
		`{"configJSON":"{}","memoryLimitMB":-1}`,
		`{"configJSON":"{}","memoryLimitMB":4097}`,
		`{"configJSON":"{}","tcpMaxConnections":-1}`,
		`{"configJSON":"{}","tcpMaxConnections":4097}`,
		`{"configJSON":"{}","udpMaxConnections":-1}`,
		`{"configJSON":"{}","udpMaxConnections":4097}`,
		`{"configJSON":"{}","logLevel":"bogus"}`,
		`{"configJSON":"{}","unknownField":1}`,
		`{"configJSON":"{}","routePolicy":{"unknownField":1}}`,
		`{"configJSON":"{}"} {"configJSON":"{}"}`,
	} {
		if _, err := decodeVPNRequest(json.RawMessage(badPayload)); err == nil || err.Error() != "invalid_vpn_request" {
			t.Fatalf("invalid payload %s: got %v, want invalid_vpn_request", badPayload, err)
		}
	}
}
