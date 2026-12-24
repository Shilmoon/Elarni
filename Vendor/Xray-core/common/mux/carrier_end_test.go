package mux

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/bitmask"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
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

type blockingCloseWriter struct {
	entered chan struct{}
	release chan struct{}
}

func (w *blockingCloseWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return nil
}
func (w *blockingCloseWriter) Close() error { close(w.entered); <-w.release; return nil }

// Closing a session whose output is draining must not hold the session-manager lock
// while still completing s.output before waking the session's done waiter.
func TestMuxSessionCloseDoesNotHoldManagerLockWhileDraining(t *testing.T) {
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	defer upReader.Interrupt()
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	defer downWriter.Close()
	worker, err := NewClientWorker(transport.Link{Reader: downReader, Writer: upWriter}, ClientStrategy{MaxConcurrency: 8, MaxConnection: 16})
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, 443)}})
	in1, _ := pipe.New(pipe.WithoutSizeLimit())
	out1 := &blockingCloseWriter{entered: make(chan struct{}), release: make(chan struct{})}
	if !worker.Dispatch(ctx, &transport.Link{Reader: in1, Writer: out1}) {
		t.Fatal("first session not dispatched")
	}
	s1, ok := worker.sessionManager.Get(1)
	if !ok {
		t.Fatal("first session not found")
	}
	frame := buf.New()
	if err := (FrameMetadata{SessionID: 1, SessionStatus: SessionStatusEnd}).WriteTo(frame); err != nil {
		t.Fatal(err)
	}
	if err := downWriter.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-out1.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first session did not enter output.Close")
	}
	if s1.done.Done() {
		t.Fatal("session done closed before output.Close finished")
	}
	in2, _ := pipe.New(pipe.WithoutSizeLimit())
	out2 := &endRecorder{ended: make(chan string, 1)}
	dispatched := make(chan bool, 1)
	go func() { dispatched <- worker.Dispatch(ctx, &transport.Link{Reader: in2, Writer: out2}) }()
	select {
	case ok := <-dispatched:
		if !ok {
			t.Fatal("second session dispatch returned false")
		}
	case <-time.After(2 * time.Second):
		close(out1.release)
		t.Fatal("second mux session blocked while first session drained output.Close")
	}
	close(out1.release)
	select {
	case <-s1.done.Wait():
	case <-time.After(2 * time.Second):
		t.Fatal("first session done did not wake after output.Close finished")
	}
}

// XUDP detach must finish under the old SessionManager lock before a concurrent
// x.Mux.Close(false) from a replacement carrier can return and mark x Active again.
func TestXUDPDetachSerializesUnderSessionManagerLock(t *testing.T) {
	for _, tc := range []struct {
		name  string
		close func(*SessionManager, *Session)
	}{
		{"manager Close", func(m *SessionManager, _ *Session) { _ = m.Close() }},
		{"manager Interrupt", func(m *SessionManager, _ *Session) { m.Interrupt() }},
		{"session Close", func(_ *SessionManager, s *Session) { _ = s.Close(false) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for range 50 {
				m := NewSessionManager()
				in, _ := pipe.New(pipe.WithoutSizeLimit())
				x := &XUDP{Status: Active}
				s := &Session{ID: 1, parent: m, input: in, XUDP: x}
				x.Mux = s
				m.Add(s)

				done := make(chan struct{})
				go func() {
					tc.close(m, s)
					close(done)
				}()
				// Replacement carrier detaches from old manager and marks x Active.
				_ = x.Mux.Close(false)
				XUDPManager.Lock()
				if x.Status != Expiring {
					XUDPManager.Unlock()
					<-done
					t.Fatalf("x.Mux.Close(false) returned before old teardown marked XUDP Expiring (status=%d)", x.Status)
				}
				x.Status = Active
				XUDPManager.Unlock()
				<-done
				XUDPManager.Lock()
				got := x.Status
				XUDPManager.Unlock()
				if got != Active {
					t.Fatalf("old teardown overwrote replacement XUDP status to %d, want Active", got)
				}
			}
		})
	}
}

// drainingOutput is a session's output whose end waits for what it queued to reach an app that does not read
// (as proxy/tun's async TCPWriter on Windows).
type drainingOutput struct {
	written int
	entered chan string
	release chan struct{}
}

func (w *drainingOutput) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.written += int(mb.Len())
	buf.ReleaseMulti(mb)
	return nil
}
func (w *drainingOutput) Draining() bool { return true }
func (w *drainingOutput) Close() error   { w.entered <- "close"; <-w.release; return nil }
func (w *drainingOutput) Interrupt()     { w.entered <- "interrupt"; <-w.release }

// A session the server ends while its output drains ends off the carrier's reader, so the END of the next
// session in the same buffer is read at once; the drained one still ends its output (closed, or interrupted
// for the server's error option) before its done wakes the dispatch waiter, and leaves the manager last.
func TestServerEndOfADrainingSessionDoesNotHoldTheReader(t *testing.T) {
	for _, tc := range []struct {
		option bitmask.Byte
		want   string
	}{
		{0, "close"},
		{OptionError, "interrupt"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
			defer upReader.Interrupt()
			downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
			defer downWriter.Close()
			worker, err := NewClientWorker(transport.Link{Reader: downReader, Writer: upWriter}, ClientStrategy{MaxConcurrency: 8, MaxConnection: 16})
			if err != nil {
				t.Fatal(err)
			}
			defer worker.Close()
			ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, 443)}})
			out1 := &drainingOutput{entered: make(chan string, 1), release: make(chan struct{})}
			out2 := &endRecorder{ended: make(chan string, 1)}
			for _, w := range []buf.Writer{out1, out2} {
				in, _ := pipe.New(pipe.WithoutSizeLimit())
				if !worker.Dispatch(ctx, &transport.Link{Reader: in, Writer: w}) {
					t.Fatal("session not dispatched")
				}
			}
			s1, ok := worker.sessionManager.Get(1)
			if !ok {
				t.Fatal("first session not found")
			}

			frame := buf.New()
			for _, meta := range []FrameMetadata{
				{SessionID: 1, SessionStatus: SessionStatusEnd, Option: tc.option},
				{SessionID: 1, SessionStatus: SessionStatusKeep, Option: OptionData},
				{SessionID: 2, SessionStatus: SessionStatusEnd},
			} {
				if err := meta.WriteTo(frame); err != nil {
					t.Fatal(err)
				}
				if meta.Option.Has(OptionData) {
					// One byte arriving after END while output termination is blocked.
					if _, err := frame.Write([]byte{0, 1, 'x'}); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := downWriter.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
				t.Fatal(err)
			}
			select {
			case how := <-out1.entered:
				if how != tc.want {
					t.Fatalf("the draining session's output got %s; want %s", how, tc.want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the draining session's output was not ended")
			}
			if how := endedBy(t, out2); how != "close" {
				t.Fatalf("the second session's output got %s; want close", how)
			}
			if out1.written != 0 {
				t.Errorf("delivered %d bytes after END", out1.written)
			}
			if s1.done.Done() {
				t.Fatal("done woke the dispatch waiter before the output ended")
			}
			if _, ok := worker.sessionManager.Get(1); !ok {
				t.Fatal("the draining session left the manager before its output ended")
			}

			close(out1.release)
			select {
			case <-s1.done.Wait():
			case <-time.After(5 * time.Second):
				t.Fatal("done did not wake after the output ended")
			}
			deadline := time.Now().Add(5 * time.Second)
			for worker.sessionManager.Size() != 0 {
				if time.Now().After(deadline) {
					t.Fatal("the drained session stayed in the manager")
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
}

// A session that the server ends with its error option, or whose carrier ends, leaves what the carrier had
// delivered to be read, and then an error: not the end of a whole reply.
func TestACutSessionLeavesItsReplyToBeRead(t *testing.T) {
	for _, cut := range []string{"server's error", "carrier"} {
		upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
		downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
		worker, err := NewClientWorker(transport.Link{Reader: downReader, Writer: upWriter}, ClientStrategy{MaxConcurrency: 8, MaxConnection: 16})
		if err != nil {
			t.Fatal(err)
		}
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, 443)}})
		input, _ := pipe.New(pipe.WithoutSizeLimit())
		reply, output := pipe.New(pipe.WithoutSizeLimit())
		if !worker.Dispatch(ctx, &transport.Link{Reader: input, Writer: output}) {
			t.Fatal("not dispatched")
		}
		// The server answers a session that it was told of.
		opened, err := upReader.ReadMultiBuffer()
		if err != nil {
			t.Fatal(err)
		}
		buf.ReleaseMulti(opened)
		if err := NewResponseWriter(1, downWriter, protocol.TransferTypeStream).WriteMultiBuffer(buf.MergeBytes(nil, []byte("reply"))); err != nil {
			t.Fatal(err)
		}
		if cut == "carrier" {
			downWriter.Close()
		} else {
			frame := buf.New()
			if err := (FrameMetadata{SessionID: 1, SessionStatus: SessionStatusEnd, Option: OptionError}).WriteTo(frame); err != nil {
				t.Fatal(err)
			}
			if err := downWriter.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
				t.Fatal(err)
			}
		}
		// The session has ended, and nothing was read of its reply.
		for deadline := time.Now().Add(5 * time.Second); worker.sessionManager.Size() != 0; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the session did not end", cut)
			}
		}
		if got, err := reply.ReadMultiBufferTimeout(5 * time.Second); got.String() != "reply" || err != nil {
			t.Errorf("%s: read %q, %v", cut, got, err)
		}
		if _, err := reply.ReadMultiBufferTimeout(5 * time.Second); err != io.ErrClosedPipe {
			t.Errorf("%s: the reply ended with %v; want %v", cut, err, io.ErrClosedPipe)
		}
		worker.Close()
		upReader.Interrupt()
	}
}
