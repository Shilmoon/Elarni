package mux

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// A page can ask an HTTP inbound for http://v1.mux.cool/. What the inbound sends on is no mux frame, so the
// server worker ends; its downlink must end too, or the inbound waits for the answer for good.
func TestServerWorkerEndEndsItsDownlink(t *testing.T) {
	link, err := (&Server{dispatcher: &echoDispatcher{}}).Dispatch(context.Background(), net.TCPDestination(muxCoolAddress, muxCoolPort))
	if err != nil {
		t.Fatal(err)
	}
	if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("GET / HTTP/1.1\r\nHost: v1.mux.cool\r\n\r\n"))}); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- buf.Copy(link.Reader, buf.Discard) }()
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("the worker ended and its downlink stayed open")
	}
}

// stuckWriter is a downlink that takes nothing until it is interrupted, as a connection whose other end
// stopped reading.
type stuckWriter struct{ writing, interrupted chan struct{} }

func (w *stuckWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	close(w.writing)
	<-w.interrupted
	return io.ErrClosedPipe
}

func (w *stuckWriter) Interrupt() { close(w.interrupted) }

// A session blocked in a write to the downlink holds the lock of the writer its worker's sessions share.
// The end of the worker must reach the downlink without that lock, or that session never ends.
func TestServerWorkerEndFreesABlockedWriter(t *testing.T) {
	stuck := &stuckWriter{writing: make(chan struct{}), interrupted: make(chan struct{})}
	uplink, carrier := pipe.New(pipe.WithoutSizeLimit())
	worker, err := NewServerWorker(context.Background(), &echoDispatcher{}, &transport.Link{Reader: uplink, Writer: stuck})
	if err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() {
		written <- NewResponseWriter(1, worker.link.Writer, protocol.TransferTypeStream).writeMetaOnly()
	}()
	<-stuck.writing

	carrier.Close()
	select {
	case err := <-written:
		if err == nil {
			t.Fatal("the blocked write reported no error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the worker ended and its writer stayed blocked")
	}
}
