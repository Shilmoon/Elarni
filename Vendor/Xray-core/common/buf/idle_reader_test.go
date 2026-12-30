//go:build unix && !openbsd

package buf_test

import (
	"bytes"
	"errors"
	"io"
	gonet "net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func tcpPairs(t *testing.T, n int) (near, far []gonet.Conn) {
	t.Helper()
	listener, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for range n {
		c, err := gonet.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		peer, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close(); peer.Close() })
		near, far = append(near, c), append(far, peer)
	}
	return near, far
}

// Elarni: each open connection held the buffers of two reads that only waited, 16 KB, and up to 128 KB after a fast
// download: an iPhone ends the VPN at 52 MB.
func TestWaitingTCPReadsHoldNoBuffer(t *testing.T) {
	const conns = 100
	for name, wrap := range map[string]func(gonet.Conn) io.Reader{
		"plain":   func(c gonet.Conn) io.Reader { return c },
		"counted": func(c gonet.Conn) io.Reader { return &stat.CounterConnection{Connection: c} },
	} {
		t.Run(name, func(t *testing.T) {
			var readers sync.WaitGroup
			t.Cleanup(readers.Wait) // after the connections are closed
			near, far := tcpPairs(t, conns)
			heapInUse() // what the pool still held goes with the second collection
			before := heapInUse()
			type result struct {
				mb  buf.MultiBuffer
				err error
			}
			results := make([]chan result, conns)
			payload := bytes.Repeat([]byte("0123456789abcdef"), 16<<10) // 256 KB: the reader grows to its largest read
			for i, c := range near {
				results[i] = make(chan result, 1)
				loaded := make(chan struct{})
				readers.Go(func() {
					reader := buf.NewReader(wrap(c))
					var got []byte
					for len(got) < len(payload) {
						mb, err := reader.ReadMultiBuffer()
						if err != nil {
							t.Error(err)
							break
						}
						got = append(got, mb.String()...)
						buf.ReleaseMulti(mb)
					}
					if !bytes.Equal(got, payload) {
						t.Error("the bytes differ")
					}
					got = nil
					close(loaded)
					mb, err := reader.ReadMultiBuffer()
					results[i] <- result{mb, err}
				})
				if _, err := far[i].Write(payload); err != nil {
					t.Fatal(err)
				}
				<-loaded
			}
			// Buffers of the pool stay for one more collection.
			grown := int64(heapInUse()) - int64(before)
			for deadline := time.Now().Add(5 * time.Second); grown > conns*4<<10 && time.Now().Before(deadline); {
				time.Sleep(20 * time.Millisecond)
				grown = int64(heapInUse()) - int64(before)
			}
			if grown > conns*4<<10 {
				t.Errorf("%d waiting reads hold %d KB each", conns, grown/conns>>10)
			}
			far[0].Write([]byte("next"))
			if r := <-results[0]; r.err != nil || r.mb.String() != "next" {
				t.Errorf("read %q: %v", r.mb.String(), r.err)
			}
			far[1].Close()
			if r := <-results[1]; r.err != io.EOF {
				t.Errorf("a closed connection reads %v", r.err)
			}
			near[2].SetReadDeadline(time.Now())
			if r := <-results[2]; !errors.Is(r.err, os.ErrDeadlineExceeded) {
				t.Errorf("a deadline reads %v", r.err)
			}
			near[3].Close()
			if r := <-results[3]; !errors.Is(r.err, gonet.ErrClosed) {
				t.Errorf("a close of our own reads %v", r.err)
			}
		})
	}
}
