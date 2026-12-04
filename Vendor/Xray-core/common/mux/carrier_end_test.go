package mux

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// endRecorder is a session's output that tells how it was ended.
type endRecorder struct{ ended chan string }

func (r *endRecorder) WriteMultiBuffer(mb buf.MultiBuffer) error { buf.ReleaseMulti(mb); return nil }
func (r *endRecorder) Close() error                              { r.ended <- "close"; return nil }
func (r *endRecorder) Interrupt()                                { r.ended <- "interrupt" }

// carrierWorker is a client worker over a carrier the test ends; it returns the session's output, the
// carrier's two ends and the app's upload.
func carrierWorker(t *testing.T) (*endRecorder, *pipe.Writer, *pipe.Reader, *pipe.Writer) {
	t.Helper()
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	worker, err := NewClientWorker(transport.Link{Reader: downReader, Writer: upWriter}, ClientStrategy{MaxConcurrency: 8, MaxConnection: 16})
	if err != nil {
		t.Fatal(err)
	}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, 443)}})
	input, upload := pipe.New(pipe.WithoutSizeLimit())
	output := &endRecorder{ended: make(chan string, 2)}
	if !worker.Dispatch(ctx, &transport.Link{Reader: input, Writer: output}) {
		t.Fatal("not dispatched")
	}
	return output, downWriter, upReader, upload
}

func endedBy(t *testing.T, output *endRecorder) string {
	t.Helper()
	select {
	case how := <-output.ended:
		return how
	case <-time.After(2 * time.Second):
		t.Fatal("the session was not ended")
	}
	return ""
}

// A carrier that ends under a session cuts its reply: the session's output is interrupted (the TUN resets
// the app), not closed as a reply that ended (a FIN, which passes a cut body without a length for whole).
func TestCarrierEndInterruptsItsSessions(t *testing.T) {
	for _, end := range []struct {
		name string
		do   func(down *pipe.Writer)
	}{
		{"closed", func(down *pipe.Writer) { down.Close() }},
		{"failed", func(down *pipe.Writer) { down.Interrupt() }},
	} {
		output, down, _, _ := carrierWorker(t)
		end.do(down)
		if how := endedBy(t, output); how != "interrupt" {
			t.Errorf("carrier %s: the session's output got %s; want interrupt", end.name, how)
		}
	}
}

// A carrier that fails while the app uploads cuts the reply too.
func TestCarrierWriteFailureInterruptsTheSession(t *testing.T) {
	output, _, up, upload := carrierWorker(t)
	up.Interrupt()
	upload.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("request"))})
	if how := endedBy(t, output); how != "interrupt" {
		t.Fatalf("the session's output got %s; want interrupt", how)
	}
}

// A session the server ends keeps the end of its reply.
func TestServerEndClosesItsSession(t *testing.T) {
	output, down, _, _ := carrierWorker(t)
	frame := buf.New()
	meta := FrameMetadata{SessionID: 1, SessionStatus: SessionStatusEnd}
	if err := meta.WriteTo(frame); err != nil {
		t.Fatal(err)
	}
	if err := down.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
		t.Fatal(err)
	}
	if how := endedBy(t, output); how != "close" {
		t.Fatalf("the server's end gave the session's output %s; want close", how)
	}
}
