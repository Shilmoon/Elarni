package multiplex

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// A client can send what is no mux frame, so the server worker ends; its downlink must end too, or the inbound
// waits for the answer for good.
func TestServerWorkerEndEndsItsDownlink(t *testing.T) {
	uplink, carrier := pipe.New(pipe.WithoutSizeLimit())
	downlink, answers := pipe.New(pipe.WithoutSizeLimit())
	NewServerWorker(context.Background(), (&echoDispatcher{}).dispatch, &transport.Link{Reader: uplink, Writer: answers})
	if err := carrier.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("GET / HTTP/1.1\r\nHost: v1.mux.cool\r\n\r\n"))}); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- buf.Copy(downlink, buf.Discard) }()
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
	written := make(chan error, 1)
	NewServerWorker(context.Background(), func(_ context.Context, _ net.Destination, link *transport.Link) error {
		written <- link.Writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte("reply")))
		return nil
	}, &transport.Link{Reader: uplink, Writer: stuck})
	if err := writeFrames(&Session{ID: 1, target: net.TCPDestination(net.LocalHostIP, 443), first: true}, carrier, nil); err != nil {
		t.Fatal(err)
	}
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
