package tun_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/tun"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// closedWindowApp is an app that reads 64 KiB and then closes its receive window until release.
type closedWindowApp struct {
	mu      sync.Mutex
	got     int
	once    sync.Once
	blocked chan struct{}
	release chan struct{}
}

func (a *closedWindowApp) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	a.mu.Lock()
	full := a.got >= 64<<10
	a.mu.Unlock()
	if full {
		a.once.Do(func() { close(a.blocked) })
		<-a.release
	}
	a.mu.Lock()
	a.got += int(mb.Len())
	a.mu.Unlock()
	return nil
}

func (a *closedWindowApp) received() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.got
}

// closeEntered tells when the session's output starts its Close, which waits for the async drain.
type closeEntered struct {
	*tun.TCPWriter
	entered chan struct{}
}

func (w *closeEntered) Close() error {
	close(w.entered)
	return w.TCPWriter.Close()
}

type userCounter struct{ n atomic.Int64 }

func (c *userCounter) Value() int64      { return c.n.Load() }
func (c *userCounter) Set(v int64) int64 { return c.n.Swap(v) }
func (c *userCounter) Add(d int64) int64 { return c.n.Add(d) }

// A Mux session the server ends while its async (Windows) TUN writer still drains to an app whose receive
// window is closed must not hold the carrier's reader: the END of another session in the same buffer ends
// that session at once. The drained session still gets its whole reply before its FIN, and its flow lasts
// until then. Also behind the dispatcher's user traffic counter, which wraps the TUN's writer.
func TestMuxEndWhileAsyncTCPWriterDrainsDoesNotHoldOtherSessions(t *testing.T) {
	for _, tc := range []struct {
		name string
		wrap func(buf.Writer) (buf.Writer, func() int64)
	}{
		{"direct", func(w buf.Writer) (buf.Writer, func() int64) { return w, nil }},
		{"user stats", func(w buf.Writer) (buf.Writer, func() int64) {
			c := new(userCounter)
			return &dispatcher.SizeStatWriter{Counter: c, Writer: w}, c.Value
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testMuxEndWhileAsyncTCPWriterDrains(t, tc.wrap)
		})
	}
}

func testMuxEndWhileAsyncTCPWriterDrains(t *testing.T, wrap func(buf.Writer) (buf.Writer, func() int64)) {
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	defer upReader.Interrupt()
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	defer downWriter.Close()
	worker := multiplex.NewClientWorker(context.Background(), transport.Link{Reader: downReader, Writer: upWriter}, multiplex.ClientStrategy{MaxConcurrency: 8, MaxConnection: 16})
	defer worker.Close()
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, 443)}})

	app := &closedWindowApp{blocked: make(chan struct{}), release: make(chan struct{})}
	defer func() {
		select {
		case <-app.release:
		default:
			close(app.release)
		}
	}()
	firstFIN := make(chan int, 1)
	firstTUN := &closeEntered{
		TCPWriter: &tun.TCPWriter{
			Writer:     app,
			Async:      true,
			CancelCh:   ctx.Done(),
			CloseWrite: func() error { firstFIN <- app.received(); return nil },
		},
		entered: make(chan struct{}),
	}
	first, counted := wrap(firstTUN)
	secondFIN := make(chan struct{})
	second, _ := wrap(&tun.TCPWriter{Writer: buf.Discard, CloseWrite: func() error { close(secondFIN); return nil }})
	var over []chan struct{}
	for _, w := range []buf.Writer{first, second} {
		input, _ := pipe.New(pipe.WithoutSizeLimit())
		over = append(over, dispatchOn(t, ctx, worker, &transport.Link{Reader: input, Writer: w}))
	}

	// 72 KiB of reply: the first 64 KiB go synchronously, the rest starts the async pipe, whose write the
	// app's closed window holds.
	const reply = 9 * 8192
	for range reply / 8192 {
		if err := first.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(make([]byte, 8192))}); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-app.blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("the async drain did not reach the closed window")
	}

	// Both ENDs in one buffer of the carrier.
	frame := buf.New()
	for _, id := range []uint16{1, 2} {
		if err := (multiplex.FrameMetadata{SessionID: id, SessionStatus: multiplex.SessionStatusEnd}).WriteTo(frame); err != nil {
			t.Fatal(err)
		}
	}
	if err := downWriter.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-firstTUN.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the first session's END did not close its output")
	}
	// The app's window stays closed until the second END is seen: no timing decides the outcome.
	select {
	case <-secondFIN:
	case <-time.After(5 * time.Second):
		t.Fatal("the second session's END waited for the first session's drain")
	}
	select {
	case got := <-firstFIN:
		t.Fatalf("the first session got its FIN after %d of %d bytes, before its drain", got, reply)
	default:
	}
	// The flow of the draining session lasts until its output ends; the other is over.
	waitOver(t, over[1])
	select {
	case <-over[0]:
		t.Fatal("the first flow was over before its drain")
	default:
	}

	close(app.release)
	select {
	case got := <-firstFIN:
		if got != reply {
			t.Fatalf("the first session's FIN came after %d bytes, want %d", got, reply)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the first session did not end after its drain")
	}
	waitOver(t, over[0])
	if n := worker.ActiveConnections(); n != 0 {
		t.Fatalf("active sessions = %d, want 0", n)
	}
	if counted != nil && counted() != reply {
		t.Fatalf("user downlink counter = %d, want %d", counted(), reply)
	}
}

// dispatchOn carries link in a session of worker, and ends the app's side after it as the outbound's handler does
// (app/proxyman/outbound/handler.go). The result is closed then.
func dispatchOn(t *testing.T, ctx context.Context, worker *multiplex.ClientWorker, link *transport.Link) chan struct{} {
	t.Helper()
	admitted, over := make(chan bool, 1), make(chan struct{})
	go func() {
		defer close(over)
		err := multiplex.Dispatch(ctx, link, func(ctx context.Context, s *multiplex.Session) error {
			ok := worker.TryAdmit(ctx, s)
			admitted <- ok
			if !ok {
				return errors.New("not admitted")
			}
			return nil
		})
		if err != nil {
			pipe.FailReply(ctx, link.Writer)
		} else {
			common.Close(link.Writer)
		}
		common.Interrupt(link.Reader)
	}()
	if !<-admitted {
		t.Fatal("session not dispatched")
	}
	return over
}

func waitOver(t *testing.T, over chan struct{}) {
	t.Helper()
	select {
	case <-over:
	case <-time.After(5 * time.Second):
		t.Fatal("the flow is not over")
	}
}
