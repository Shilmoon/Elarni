//go:build unix && !openbsd

package tls

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	gonet "net"
	"runtime"
	"sync"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/xray-core/common/buf"
)

func heapInUse() uint64 {
	var stats runtime.MemStats
	runtime.GC()
	runtime.GC() // what a pool held goes with the second one
	runtime.ReadMemStats(&stats)
	return stats.HeapInuse
}

// Elarni: a TLS connection kept a buffer of up to 48 KB, for its largest records, while it waited for the next one,
// and its reader held another 8 KB.
func TestWaitingTLSReadsHoldNoRecordBuffer(t *testing.T) {
	const conns = 40
	_, _, serverCert, _ := generateTestCAAndLeaf(t, "loopback.test")
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{serverCert}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	payload := bytes.Repeat([]byte("0123456789abcdef"), 16<<10)
	for _, test := range []struct {
		name      string
		handshake bool // without one, the first read has to make it
		client    func(gonet.Conn, *tls.Config) gonet.Conn
	}{
		{"utls", true, func(c gonet.Conn, config *tls.Config) gonet.Conn { return UClient(c, config, &utls.HelloChrome_Auto) }},
		{"utls first read", false, func(c gonet.Conn, config *tls.Config) gonet.Conn { return UClient(c, config, &utls.HelloChrome_Auto) }},
		{"go", true, Client},
		{"go first read", false, Client},
	} {
		t.Run(test.name, func(t *testing.T) {
			type end struct {
				server gonet.Conn
				read   chan string
				err    chan error
			}
			ends := make([]end, conns)
			var readers sync.WaitGroup
			t.Cleanup(readers.Wait) // after the connections are closed
			for i := range ends {
				raw, err := gonet.Dial("tcp", listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { raw.Close() })
				raw.SetDeadline(time.Now().Add(20 * time.Second))
				server, err := listener.Accept()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { server.Close() })
				ends[i] = end{server, make(chan string, 1), make(chan error, 1)}
				ready := make(chan struct{})
				readers.Go(func() {
					conn := test.client(raw, &tls.Config{ServerName: "loopback.test", InsecureSkipVerify: true})
					if test.handshake {
						if err := conn.(Interface).HandshakeContext(context.Background()); err != nil {
							t.Error(err)
						}
					}
					reader := buf.NewReader(conn)
					for size := 5; ; size = len(payload) {
						var got []byte
						for len(got) < size {
							mb, err := reader.ReadMultiBuffer()
							if err != nil {
								ends[i].err <- err
								return
							}
							got = append(got, mb.String()...)
							buf.ReleaseMulti(mb)
							if size == len(payload) && string(got) == "next" {
								break
							}
						}
						if size == 5 {
							close(ready)
						} else {
							ends[i].read <- string(got)
						}
					}
				})
				if _, err := io.WriteString(server, "hello"); err != nil {
					t.Fatal(err)
				}
				<-ready
			}
			before := heapInUse()
			for _, end := range ends {
				if _, err := end.server.Write(payload); err != nil {
					t.Fatal(err)
				}
				if got := <-end.read; got != string(payload) {
					t.Fatalf("the bytes differ: %d of %d", len(got), len(payload))
				}
			}
			grown := int64(heapInUse()) - int64(before)
			for deadline := time.Now().Add(3 * time.Second); grown > conns*8<<10 && time.Now().Before(deadline); {
				time.Sleep(20 * time.Millisecond)
				grown = int64(heapInUse()) - int64(before)
			}
			if grown > conns*8<<10 {
				t.Errorf("after a download each of %d waiting connections holds %d KB more", conns, grown/conns>>10)
			}
			io.WriteString(ends[0].server, "next")
			if got := <-ends[0].read; got != "next" {
				t.Errorf("read %d bytes", len(got))
			}
			ends[0].server.Close()
			if err := <-ends[0].err; err != io.EOF {
				t.Errorf("a closed connection reads %v", err)
			}
		})
	}
}

// Elarni: a TLS connection remembers that it has ended. A read after that must not wait for the socket, which the
// server may leave open for as long as it likes.
func TestReadAfterTheEndOfTLSDoesNotWait(t *testing.T) {
	_, _, serverCert, _ := generateTestCAAndLeaf(t, "loopback.test")
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{serverCert}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, test := range []struct {
		name   string
		client func(gonet.Conn, *tls.Config) gonet.Conn
	}{
		{"utls", func(c gonet.Conn, config *tls.Config) gonet.Conn { return UClient(c, config, &utls.HelloChrome_Auto) }},
		{"go", Client},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, err := gonet.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			server, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			sent := make(chan error, 1)
			go func() {
				_, err := io.WriteString(server, "hello")
				if err == nil {
					err = server.(*tls.Conn).CloseWrite() // close_notify; TCP stays open
				}
				sent <- err
			}()
			reader := buf.NewReader(test.client(raw, &tls.Config{ServerName: "loopback.test", InsecureSkipVerify: true}))
			raw.SetDeadline(time.Now().Add(10 * time.Second))
			var got string
			for err == nil {
				var mb buf.MultiBuffer
				if mb, err = reader.ReadMultiBuffer(); !mb.IsEmpty() {
					got += mb.String()
				}
				buf.ReleaseMulti(mb)
			}
			if got != "hello" || err != io.EOF {
				t.Fatalf("read %q and then %v", got, err)
			}
			if err := <-sent; err != nil {
				t.Fatal(err)
			}
			raw.SetDeadline(time.Now().Add(2 * time.Second))
			start := time.Now()
			mb, err := reader.ReadMultiBuffer()
			buf.ReleaseMulti(mb)
			if took := time.Since(start); err != io.EOF || took > time.Second {
				t.Errorf("the next read took %v and returned %v, want EOF at once", took, err)
			}
		})
	}
}

// Elarni: that end may have come together with the last bytes, where io.ReadFull drops it, before there was a reader:
// a reply that is a header only.
func TestReadAfterAHeaderThatEndedTLSDoesNotWait(t *testing.T) {
	_, _, serverCert, _ := generateTestCAAndLeaf(t, "loopback.test")
	listener, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, test := range []struct {
		name   string
		client func(gonet.Conn, *tls.Config) gonet.Conn
	}{
		{"utls", func(c gonet.Conn, config *tls.Config) gonet.Conn { return UClient(c, config, &utls.HelloChrome_Auto) }},
		{"go", Client},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, err := gonet.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			below, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer below.Close()
			raw.SetDeadline(time.Now().Add(10 * time.Second))
			held := &heldWrites{Conn: below}
			sent := make(chan error, 1)
			go func() {
				server := tls.Server(held, &tls.Config{Certificates: []tls.Certificate{serverCert}, MaxVersion: tls.VersionTLS12})
				err := server.Handshake()
				held.hold = true
				if err == nil {
					_, err = server.Write([]byte{0, 0})
				}
				if err == nil {
					err = server.CloseWrite() // close_notify; TCP stays open
				}
				if err == nil {
					below.SetWriteDeadline(time.Time{}) // CloseWrite lets no write follow
					_, err = below.Write(held.held)
				}
				sent <- err
			}()
			conn := test.client(raw, &tls.Config{ServerName: "loopback.test", InsecureSkipVerify: true})
			if err := conn.(Interface).HandshakeContext(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := <-sent; err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(conn, make([]byte, 2)); err != nil {
				t.Fatal(err)
			}
			raw.SetDeadline(time.Now().Add(2 * time.Second))
			start := time.Now()
			mb, err := buf.NewReader(conn).ReadMultiBuffer()
			buf.ReleaseMulti(mb)
			if took := time.Since(start); err != io.EOF || took > time.Second {
				t.Errorf("the read after the header took %v and returned %v, want EOF at once", took, err)
			}
		})
	}
}

// heldWrites keeps what is written once hold is set, to send it in one piece.
type heldWrites struct {
	gonet.Conn
	hold bool
	held []byte
}

func (c *heldWrites) Write(b []byte) (int, error) {
	if !c.hold {
		return c.Conn.Write(b)
	}
	c.held = append(c.held, b...)
	return len(b), nil
}
