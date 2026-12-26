package xdns

import (
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

// An expired read deadline wakes a waiting reader, as QUIC does before it closes, and leaves the client open:
// an answer that comes meanwhile waits, and is read once the deadline is cleared. Close still ends a reader.
func TestClientReadDeadline(t *testing.T) {
	h := newClientHarness(t, 1, TypeTXT)
	if err := h.c.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	await(t, h.readEnded, "the deadline did not wake the reader")

	i, query := h.write("ping")
	h.resolvers[i].answers <- h.answer(query, "pong", nil)
	b := make([]byte, 64)
	if n, _, err := h.c.ReadFrom(b); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a read past the deadline: %d bytes, %v", n, err)
	}
	if err := h.c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if n, _, err := h.c.ReadFrom(b); err != nil || string(b[:n]) != "pong" {
		t.Fatalf("a read without a deadline: %q, %v; want the answer that waited", b[:n], err)
	}

	read := make(chan error, 1)
	go func() {
		_, _, err := h.c.ReadFrom(b)
		read <- err
	}()
	h.c.Close()
	select {
	case err := <-read:
		if err != io.ErrClosedPipe {
			t.Fatalf("a read after Close: %v, want %v", err, io.ErrClosedPipe)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not end the reader")
	}
}
