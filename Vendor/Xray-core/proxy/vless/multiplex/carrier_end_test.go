package multiplex

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/bitmask"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// endRecorder is a session's output that tells how it was ended.
type endRecorder struct{ ended chan string }

func (r *endRecorder) WriteMultiBuffer(mb buf.MultiBuffer) error { buf.ReleaseMulti(mb); return nil }
func (r *endRecorder) Close() error                              { r.ended <- "close"; return nil }
func (r *endRecorder) Interrupt()                                { r.ended <- "interrupt" }

// pipedWorker is a client worker over a carrier whose two far ends the test holds.
func pipedWorker(t *testing.T) (worker *ClientWorker, up *pipe.Reader, down *pipe.Writer) {
	t.Helper()
	up, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, down := pipe.New(pipe.WithoutSizeLimit())
	worker = NewClientWorker(context.Background(), transport.Link{Reader: downReader, Writer: upWriter}, ClientStrategy{MaxConcurrency: 8, MaxConnection: 16})
	t.Cleanup(func() { worker.Close(); down.Close(); up.Interrupt() })
	return worker, up, down
}

// dispatchOn carries link in a session of worker.
func dispatchOn(t *testing.T, worker *ClientWorker, link *transport.Link) *dispatched {
	t.Helper()
	d, err := dispatchFlow(sessionContext(), link, workerAdmit(worker))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *dispatched) isOver() bool {
	select {
	case <-d.over:
		return true
	default:
		return false
	}
}

// carrierWorker is a client worker over a carrier the test ends; it returns the session's output, the
// carrier's two ends and the app's upload.
func carrierWorker(t *testing.T) (*endRecorder, *pipe.Writer, *pipe.Reader, *pipe.Writer) {
	t.Helper()
	worker, upReader, downWriter := pipedWorker(t)
	input, upload := pipe.New(pipe.WithoutSizeLimit())
	output := &endRecorder{ended: make(chan string, 2)}
	dispatchOn(t, worker, &transport.Link{Reader: input, Writer: output})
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

// The end of a session whose output is draining must not hold up the carrier, while it still completes the
// output before the flow's dispatch returns.
func TestMuxSessionCloseDoesNotHoldManagerLockWhileDraining(t *testing.T) {
	worker, _, downWriter := pipedWorker(t)
	in1, _ := pipe.New(pipe.WithoutSizeLimit())
	out1 := &blockingCloseWriter{entered: make(chan struct{}), release: make(chan struct{})}
	s1 := dispatchOn(t, worker, &transport.Link{Reader: in1, Writer: out1})
	if err := downWriter.WriteMultiBuffer(endFrame(1, false)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-out1.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first session did not enter output.Close")
	}
	if s1.isOver() {
		t.Fatal("the flow was over before output.Close finished")
	}
	in2, _ := pipe.New(pipe.WithoutSizeLimit())
	out2 := &endRecorder{ended: make(chan string, 1)}
	second := make(chan error, 1)
	go func() {
		_, err := dispatchFlow(sessionContext(), &transport.Link{Reader: in2, Writer: out2}, workerAdmit(worker))
		second <- err
	}()
	select {
	case err := <-second:
		if err != nil {
			t.Fatal("second session: ", err)
		}
	case <-time.After(2 * time.Second):
		close(out1.release)
		t.Fatal("second mux session blocked while first session drained output.Close")
	}
	close(out1.release)
	select {
	case <-s1.over:
	case <-time.After(2 * time.Second):
		t.Fatal("the first flow did not end after output.Close finished")
	}
}

// A flow that comes back on another carrier while the old one's end detaches it belongs to the new session: the old
// end is complete before the new session has the flow, and does not touch it later.
func TestXUDPDetachSerializesWithItsReplacement(t *testing.T) {
	peer, id := net.UDPDestination(net.LocalHostIP, 9), [8]byte{'d', 'e', 't', 'a', 'c', 'h'}
	defer func() {
		XUDPManager.Lock()
		delete(XUDPManager.Map, id)
		XUDPManager.Unlock()
	}()
	server := func() *ServerWorker {
		reader, _ := pipe.New(pipe.WithoutSizeLimit())
		w := NewServerWorker(context.Background(), (&echoDispatcher{}).dispatch, &transport.Link{Reader: reader, Writer: buf.Discard})
		t.Cleanup(func() { w.Close() })
		return w
	}
	bind := func(w *ServerWorker) *Session {
		t.Helper()
		packet := &buf.BufferedReader{Reader: &buf.MultiBufferContainer{MultiBuffer: buf.MergeBytes(nil, []byte{0, 1, 'x'})}}
		if err := w.bindXUDP(context.Background(), &FrameMetadata{SessionID: 1, Target: peer, GlobalID: id, SessionStatus: SessionStatusNew, Option: OptionData}, packet); err != nil {
			t.Fatal(err)
		}
		w.RLock()
		defer w.RUnlock()
		return w.sessions[1]
	}
	// state returns whose the flow is and whether it waits to be removed.
	state := func(s *Session) (own, expires bool, phase byte) {
		s.flow.access.Lock()
		defer s.flow.access.Unlock()
		s.parent.RLock()
		defer s.parent.RUnlock()
		return s.flow.binding == s, !s.flow.Expire.IsZero(), s.phase
	}
	for _, tc := range []struct {
		name  string
		close func(*Session)
	}{
		{"carrier Close", func(s *Session) { s.parent.Close() }},
		{"carrier failure", func(s *Session) { s.parent.cancel(io.ErrUnexpectedEOF) }},
		{"carrier shutdown", func(s *Session) { s.parent.shutdown() }},
		{"session Close", func(s *Session) { _ = s.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for range 50 {
				old, next := bind(server()), server()
				done := make(chan struct{})
				go func() {
					tc.close(old)
					close(done)
				}()
				replacement := bind(next)
				if own, _, phase := state(old); own || phase != outputDone {
					<-done
					t.Fatalf("the replacement started before the old session had let go of the flow (phase %d)", phase)
				}
				<-done
				if own, expires, phase := state(replacement); replacement.flow != old.flow || !own || expires || phase != outputOpen {
					t.Fatalf("the old session's end took the flow from its replacement: its own %v, expires %v, phase %d", own, expires, phase)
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
// for the server's error option) before the flow's dispatch returns.
func TestServerEndOfADrainingSessionDoesNotHoldTheReader(t *testing.T) {
	for _, tc := range []struct {
		option bitmask.Byte
		want   string
	}{
		{0, "close"},
		{OptionError, "interrupt"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			worker, _, downWriter := pipedWorker(t)
			out1 := &drainingOutput{entered: make(chan string, 1), release: make(chan struct{})}
			out2 := &endRecorder{ended: make(chan string, 1)}
			var flows []*dispatched
			for _, w := range []buf.Writer{out1, out2} {
				in, _ := pipe.New(pipe.WithoutSizeLimit())
				flows = append(flows, dispatchOn(t, worker, &transport.Link{Reader: in, Writer: w}))
			}
			s1 := flows[0]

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
			if s1.isOver() {
				t.Fatal("the flow was over before its output ended")
			}

			close(out1.release)
			select {
			case <-s1.over:
			case <-time.After(5 * time.Second):
				t.Fatal("the flow did not end after its output")
			}
			deadline := time.Now().Add(5 * time.Second)
			for worker.ActiveConnections() != 0 {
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
		worker, upReader, downWriter := pipedWorker(t)
		input, _ := pipe.New(pipe.WithoutSizeLimit())
		reply, output := pipe.New(pipe.WithoutSizeLimit())
		flow := dispatchOn(t, worker, &transport.Link{Reader: input, Writer: output})
		// The server answers a session that it was told of.
		opened, err := upReader.ReadMultiBuffer()
		if err != nil {
			t.Fatal(err)
		}
		buf.ReleaseMulti(opened)
		if err := writeFrames(&Session{ID: 1}, downWriter, buf.MergeBytes(nil, []byte("reply"))); err != nil {
			t.Fatal(err)
		}
		if cut == "carrier" {
			downWriter.Close()
		} else {
			if err := downWriter.WriteMultiBuffer(endFrame(1, true)); err != nil {
				t.Fatal(err)
			}
		}
		// The session has ended, and nothing was read of its reply.
		select {
		case <-flow.over:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the session did not end", cut)
		}
		if got, err := reply.ReadMultiBufferTimeout(5 * time.Second); got.String() != "reply" || err != nil {
			t.Errorf("%s: read %q, %v", cut, got, err)
		}
		if _, err := reply.ReadMultiBufferTimeout(5 * time.Second); err != io.ErrClosedPipe {
			t.Errorf("%s: the reply ended with %v; want %v", cut, err, io.ErrClosedPipe)
		}
	}
}

// writeFrames writes what s sends for data to a carrier that a test holds.
func writeFrames(s *Session, to buf.Writer, data buf.MultiBuffer) error {
	for s.first || len(data) != 0 {
		frames, err := s.encodeBatch(&data)
		if err != nil {
			return err
		}
		if err := to.WriteMultiBuffer(frames); err != nil {
			return err
		}
	}
	return nil
}

// blockedOutput is a session's output whose app takes nothing.
type blockedOutput struct{ entered, release chan struct{} }

func (w *blockedOutput) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	close(w.entered)
	<-w.release
	return nil
}

// A carrier that ends while a session still writes a part of the reply to the app cuts it as well: the writer that is
// left for later has to fail, not to close. The app's own end of the flow does not.
func TestACutUnderAWriteIsNotTheEndOfTheReply(t *testing.T) {
	for _, cut := range []bool{true, false} {
		worker, _, down := pipedWorker(t)
		input, _ := pipe.New(pipe.WithoutSizeLimit())
		output := &blockedOutput{entered: make(chan struct{}), release: make(chan struct{})}
		ctx, cancel := context.WithCancel(sessionContext())
		defer cancel()
		ended := make(chan error, 1)
		go func() {
			ended <- Dispatch(ctx, &transport.Link{Reader: input, Writer: output}, workerAdmit(worker))
		}()
		waitFor(t, "the session did not start", func() bool { return worker.ActiveConnections() == 1 })
		if err := writeFrames(&Session{ID: 1}, down, buf.MergeBytes(nil, []byte("reply"))); err != nil {
			t.Fatal(err)
		}
		<-output.entered
		if cut {
			common.Must(worker.Close())
		} else {
			cancel()
		}
		select {
		case err := <-ended:
			deferred, ok := err.(interface {
				DeferWriterClose() bool
				Failed() bool
			})
			if !ok || !deferred.DeferWriterClose() || deferred.Failed() != cut {
				t.Errorf("cut %v: the flow ended with %#v", cut, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("cut %v: the flow did not end", cut)
		}
		close(output.release)
	}
}
