package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns/localdns"
	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core/runtime"
)

type testCounter struct {
	value int64
}

func (c *testCounter) Value() int64 {
	return atomic.LoadInt64(&c.value)
}

func (c *testCounter) Set(value int64) int64 {
	return atomic.SwapInt64(&c.value, value)
}

func (c *testCounter) Add(value int64) int64 {
	return atomic.AddInt64(&c.value, value) - value
}

type testConn struct {
	reader *bytes.Reader
	writer bytes.Buffer
}

func newTestConn(input []byte) *testConn {
	return &testConn{reader: bytes.NewReader(input)}
}

func (c *testConn) Read(payload []byte) (int, error) {
	return c.reader.Read(payload)
}

func (c *testConn) Write(payload []byte) (int, error) {
	return c.writer.Write(payload)
}

func (c *testConn) Close() error {
	return nil
}

func (c *testConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1080}
}

func (c *testConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 12345}
}

func (c *testConn) SetDeadline(time.Time) error {
	return nil
}

func (c *testConn) SetReadDeadline(time.Time) error {
	return nil
}

func (c *testConn) SetWriteDeadline(time.Time) error {
	return nil
}

type testDispatcher struct {
	writePayload []byte
	readBytes    int32
}

func (d *testDispatcher) Start() error {
	return nil
}

func (d *testDispatcher) Close() error {
	return nil
}

func (d *testDispatcher) Dispatch(context.Context, xnet.Destination) (*buf.Link, error) {
	return nil, nil
}

func (d *testDispatcher) DispatchLink(ctx context.Context, dest xnet.Destination, link *buf.Link) error {
	mb, err := link.Reader.ReadMultiBuffer()
	if err != nil {
		return err
	}
	atomic.StoreInt32(&d.readBytes, mb.Len())
	buf.ReleaseMulti(mb)

	return link.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(d.writePayload)})
}

func TestHandlerFlowAdmission(t *testing.T) {
	dest := xnet.TCPDestination(xnet.LocalHostIP, 443)
	run := func(h *Handler, wantDispatched bool) (xnet.Destination, xnet.Destination) {
		t.Helper()
		conn := &closableConn{testConn: newTestConn([]byte("hi"))}
		dispatcher := &testDispatcher{writePayload: []byte("ok")}
		h.dispatcher = dispatcher
		h.HandleConnection(conn, dest)
		if dispatched := atomic.LoadInt32(&dispatcher.readBytes) > 0; dispatched != wantDispatched {
			t.Fatalf("dispatched=%v, want %v", dispatched, wantDispatched)
		}
		if got := atomic.LoadInt32(&conn.closed); got != 1 {
			t.Fatalf("connection closed %d times, want 1", got)
		}
		return xnet.DestinationFromAddr(conn.RemoteAddr()), dest
	}

	h1 := &Handler{ctx: t.Context(), config: &Config{}}
	h2 := &Handler{ctx: t.Context(), config: &Config{}}

	run(h1, true)

	var allowed bool
	var calls int
	var gotSrc, gotDst xnet.Destination
	h1.SetFlowAdmission(func(src, dst xnet.Destination) bool {
		calls++
		gotSrc, gotDst = src, dst
		return allowed
	})
	for i, allow := range []bool{false, true, false} {
		allowed = allow
		wantSrc, wantDst := run(h1, allow)
		if calls != i+1 {
			t.Fatalf("callback calls=%d, want %d", calls, i+1)
		}
		if gotSrc != wantSrc || gotDst != wantDst {
			t.Fatalf("admit got (%v, %v), want (%v, %v)", gotSrc, gotDst, wantSrc, wantDst)
		}
	}

	// Hook on h1 must not affect another TUN handler instance.
	run(h2, true)
	if calls != 3 {
		t.Fatalf("h1 callback invoked for h2: calls=%d, want 3", calls)
	}

	h1.SetFlowAdmission(nil)
	run(h1, true)
}

// closableConn is a connection that is its own writer, as the ones of the stack are
type closableConn struct {
	*testConn
	closed int32
}

func (c *closableConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return nil
}

func (c *closableConn) Close() error {
	atomic.AddInt32(&c.closed, 1)
	return nil
}

// closingDispatcher does what an outbound does when the other side has no more to send
type closingDispatcher struct {
	testDispatcher
	conn   *closableConn
	closed int32
}

func (d *closingDispatcher) DispatchLink(_ context.Context, _ xnet.Destination, link *buf.Link) error {
	common.Close(link.Writer)
	d.closed = atomic.LoadInt32(&d.conn.closed)
	return nil
}

func TestHandlerClosesTunConnectionWhenBothSidesAreDone(t *testing.T) {
	conn := &closableConn{testConn: newTestConn(nil)}
	dispatcher := &closingDispatcher{conn: conn}
	handler := &Handler{
		ctx:        context.Background(),
		config:     &Config{},
		dispatcher: dispatcher,
	}
	handler.HandleConnection(conn, xnet.TCPDestination(xnet.LocalHostIP, 443))

	if dispatcher.closed != 0 {
		t.Fatal("the connection was closed with its writer, while the system may still be sending")
	}
	if got := atomic.LoadInt32(&conn.closed); got != 1 {
		t.Fatalf("connection closed %d times, want 1", got)
	}
}

func TestHandlerCountsTunConnectionTraffic(t *testing.T) {
	uplinkCounter := new(testCounter)
	downlinkCounter := new(testCounter)
	dispatcher := &testDispatcher{writePayload: []byte("downlink")}
	conn := newTestConn([]byte("uplink"))

	handler := &Handler{
		ctx:             context.Background(),
		config:          &Config{},
		dispatcher:      dispatcher,
		uplinkCounter:   uplinkCounter,
		downlinkCounter: downlinkCounter,
	}
	handler.HandleConnection(conn, xnet.TCPDestination(xnet.LocalHostIP, 443))

	if got := uplinkCounter.Value(); got != int64(len("uplink")) {
		t.Fatalf("unexpected uplink counter: got %d, want %d", got, len("uplink"))
	}
	if got := downlinkCounter.Value(); got != int64(len("downlink")) {
		t.Fatalf("unexpected downlink counter: got %d, want %d", got, len("downlink"))
	}
	if got := int(atomic.LoadInt32(&dispatcher.readBytes)); got != len("uplink") {
		t.Fatalf("dispatcher read unexpected bytes: got %d, want %d", got, len("uplink"))
	}
	if got := conn.writer.String(); got != "downlink" {
		t.Fatalf("connection write mismatch: got %q, want %q", got, "downlink")
	}
}

// a dispatcher that only returns when its context ends
type blockingDispatcher struct {
	testDispatcher
	entered chan struct{}
}

func (d *blockingDispatcher) DispatchLink(ctx context.Context, dest xnet.Destination, link *buf.Link) error {
	close(d.entered)
	<-ctx.Done()
	return ctx.Err()
}

// Closing the handler must end a dispatch that is not reading its connection: the handler's context
// is detached from the instance's, so Close is what cancels it
func TestHandlerCloseCancelsDispatches(t *testing.T) {
	dispatcher := &blockingDispatcher{entered: make(chan struct{})}
	handler := &Handler{config: &Config{}, dispatcher: dispatcher}
	handler.ctx, handler.cancel = context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		handler.HandleConnection(newTestConn(nil), xnet.TCPDestination(xnet.LocalHostIP, 443))
		close(done)
	}()
	<-dispatcher.entered
	if err := handler.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("dispatch still running after Close")
	}
}

type recordingWriter struct {
	mu      sync.Mutex
	written bytes.Buffer
	block   chan struct{}
	entered chan struct{}
	err     error
}

func (w *recordingWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.mu.Lock()
	entered, block := w.entered, w.block
	w.mu.Unlock()
	if entered != nil {
		select {
		case entered <- struct{}{}:
		default:
		}
	}
	if block != nil {
		<-block
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		buf.ReleaseMulti(mb)
		return w.err
	}
	for _, b := range mb {
		_, _ = w.written.Write(b.Bytes())
	}
	buf.ReleaseMulti(mb)
	return nil
}

func TestTCPWriterShortTransferStaysSynchronous(t *testing.T) {
	dst := &recordingWriter{}
	counter := new(testCounter)
	w := &TCPWriter{Writer: dst, Counter: counter, Async: true}
	defer w.finish()

	payload := bytes.Repeat([]byte("a"), 4096)
	if err := w.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(payload)}); err != nil {
		t.Fatal(err)
	}
	if w.pipe.Load() != nil {
		t.Fatal("short transfer unexpectedly started async pipeline goroutine")
	}
	if counter.Value() != int64(len(payload)) {
		t.Fatalf("counter = %d, want %d", counter.Value(), len(payload))
	}
}

func TestTCPWriterAsyncFlushesInOrderBeforeCloseWrite(t *testing.T) {
	dst := &recordingWriter{}
	counter := new(testCounter)
	var closeOrder atomic.Int32
	var bytesAtClose int
	w := &TCPWriter{
		Writer:  dst,
		Counter: counter,
		Async:   true,
		CloseWrite: func() error {
			dst.mu.Lock()
			bytesAtClose = dst.written.Len()
			dst.mu.Unlock()
			closeOrder.Add(1)
			return nil
		},
	}
	defer w.finish()

	var expected bytes.Buffer
	for i := range 32 {
		chunk := bytes.Repeat([]byte{byte(i + 1)}, 8192)
		expected.Write(chunk)
		b := buf.New()
		_, _ = b.Write(chunk)
		if err := w.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatalf("write %d failed: %v", i, err)
		}
	}
	if w.pipe.Load() == nil {
		t.Fatal("expected async pipeline to activate for bulk transfer")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if closeOrder.Load() != 1 {
		t.Fatalf("CloseWrite called %d times, want 1", closeOrder.Load())
	}
	if bytesAtClose != expected.Len() {
		t.Fatalf("CloseWrite saw %d flushed bytes, want %d", bytesAtClose, expected.Len())
	}
	if !bytes.Equal(dst.written.Bytes(), expected.Bytes()) {
		t.Fatal("async TCPWriter corrupted or reordered output bytes")
	}
	if counter.Value() != int64(expected.Len()) {
		t.Fatalf("counter = %d, want %d", counter.Value(), expected.Len())
	}
}

func TestTCPWriterAsyncInterruptUnblocksProducerAndResets(t *testing.T) {
	block := make(chan struct{})
	entered := make(chan struct{}, 1)
	dst := &recordingWriter{}
	var resets atomic.Int32
	w := &TCPWriter{
		Writer: dst,
		Async:  true,
		Reset: func() {
			resets.Add(1)
			select {
			case <-block:
			default:
				close(block)
			}
		},
	}

	// Reach threshold synchronously while writer is unblocked (pipe not started yet).
	writeFull(t, w, tcpAsyncThreshold/buf.Size)
	dst.mu.Lock()
	dst.block = block
	dst.entered = entered
	dst.mu.Unlock()

	// Fill async queue past tcpAsyncQueueLimit until producer blocks.
	writeDone := make(chan error, 1)
	go func() {
		for range 128 {
			b := buf.New()
			_, _ = b.Write(make([]byte, 8192))
			if err := w.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
				writeDone <- err
				return
			}
		}
		writeDone <- nil
	}()
	<-entered
	w.Interrupt()

	select {
	case err := <-writeDone:
		if err == nil {
			t.Fatal("expected producer write to fail after Interrupt")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("producer remained blocked after Interrupt")
	}
	if resets.Load() != 1 {
		t.Fatalf("Reset called %d times, want 1", resets.Load())
	}
	// finish after Interrupt must be a safe no-op.
	w.finish()
}

// writeFull writes n full buffers to w, one by one.
func writeFull(t *testing.T, w *TCPWriter, n int) {
	t.Helper()
	for range n {
		if err := w.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, buf.Size))); err != nil {
			t.Fatal(err)
		}
	}
}

// Draining holds only while the async pipe holds or writes data the app has not taken, so a Mux carrier
// ends every other session on its reader as before.
func TestTCPWriterDrainingOnlyWhileAsyncDataIsPending(t *testing.T) {
	block, entered := make(chan struct{}), make(chan struct{}, 1)
	dst := &recordingWriter{}
	w := &TCPWriter{Writer: dst, Async: true}
	defer w.finish()
	for range tcpAsyncThreshold / buf.Size {
		writeFull(t, w, 1)
		if w.Draining() {
			t.Fatal("a synchronous write reported draining")
		}
	}
	dst.mu.Lock()
	dst.block, dst.entered = block, entered
	dst.mu.Unlock()
	writeFull(t, w, 1)
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the async pipe did not write")
	}
	if !w.Draining() {
		t.Fatal("a write the app holds is not draining")
	}
	writeFull(t, w, 1)
	dst.mu.Lock()
	dst.block, dst.entered = nil, nil
	dst.mu.Unlock()
	close(block)
	deadline := time.Now().Add(2 * time.Second)
	for w.Draining() {
		if time.Now().After(deadline) {
			t.Fatal("still draining after the app took everything")
		}
		time.Sleep(time.Millisecond)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if w.Draining() {
		t.Fatal("draining after Close")
	}
	if got := dst.written.Len(); got != tcpAsyncThreshold+2*8192 {
		t.Fatalf("written = %d, want %d", got, tcpAsyncThreshold+2*8192)
	}
}

func TestTCPWriterFinishCleansUpUnclosedAsyncPipe(t *testing.T) {
	dst := &recordingWriter{}
	w := &TCPWriter{Writer: dst, Async: true}
	writeFull(t, w, tcpAsyncThreshold/buf.Size+4)
	p := w.pipe.Load()
	if p == nil {
		t.Fatal("expected async pipe to be active")
	}
	w.finish()
	select {
	case <-p.done:
	case <-time.After(2 * time.Second):
		t.Fatal("async pipe goroutine leaked after finish")
	}
}

func TestTCPWriterAsyncCloseResetsOnDrainError(t *testing.T) {
	wantErr := errors.New("write failed")
	dst := &recordingWriter{}
	var resets, closeWrites atomic.Int32
	w := &TCPWriter{
		Writer:     dst,
		Async:      true,
		Reset:      func() { resets.Add(1) },
		CloseWrite: func() error { closeWrites.Add(1); return nil },
	}
	// Reach threshold synchronously before failing the async drain.
	writeFull(t, w, tcpAsyncThreshold/buf.Size)
	dst.mu.Lock()
	dst.err = wantErr
	dst.mu.Unlock()

	writeFull(t, w, 1) // the first async chunk
	err := w.Close()
	if !errors.Is(err, wantErr) {
		t.Fatalf("Close error = %v, want %v", err, wantErr)
	}
	if resets.Load() != 1 {
		t.Fatalf("Reset called %d times, want 1", resets.Load())
	}
	if closeWrites.Load() != 0 {
		t.Fatalf("CloseWrite called %d times after drain error, want 0", closeWrites.Load())
	}
}

func TestTCPWriterInterruptAfterCloseKeepsFIN(t *testing.T) {
	dst := &recordingWriter{}
	var resets, closeWrites atomic.Int32
	w := &TCPWriter{
		Writer:     dst,
		Async:      true,
		Reset:      func() { resets.Add(1) },
		CloseWrite: func() error { closeWrites.Add(1); return nil },
	}
	writeFull(t, w, tcpAsyncThreshold/buf.Size+2)
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	w.Interrupt()
	if closeWrites.Load() != 1 {
		t.Fatalf("CloseWrite called %d times, want 1", closeWrites.Load())
	}
	if resets.Load() != 0 {
		t.Fatalf("Reset called %d times after Close completed, want 0", resets.Load())
	}
}

func TestTCPWriterAsyncBackpressureCountsBufferCapacityAndSplitsBatches(t *testing.T) {
	block, entered := make(chan struct{}), make(chan struct{}, 1)
	dst, counter := &recordingWriter{}, new(testCounter)
	w := &TCPWriter{Writer: dst, Counter: counter, Async: true}
	writeFull(t, w, tcpAsyncThreshold/buf.Size)
	dst.mu.Lock()
	dst.block, dst.entered = block, entered
	dst.mu.Unlock()
	makeShort := func() *buf.Buffer {
		b := buf.New() // 8192-byte retained capacity
		_, _ = b.Write(bytes.Repeat([]byte("x"), 64))
		return b
	}
	if err := w.WriteMultiBuffer(buf.MultiBuffer{makeShort()}); err != nil {
		t.Fatal(err)
	}
	<-entered
	// Fill queue to exact retained-capacity budget (512 KiB = 64 x 8 KiB buffers; only 4 KiB payload).
	slots := tcpAsyncQueueLimit / buf.Size
	for i := range slots {
		if err := w.WriteMultiBuffer(buf.MultiBuffer{makeShort()}); err != nil {
			t.Fatalf("write %d failed: %v", i, err)
		}
	}
	blockedDone := make(chan error, 1)
	go func() { blockedDone <- w.WriteMultiBuffer(buf.MultiBuffer{makeShort()}) }()
	select {
	case err := <-blockedDone:
		t.Fatalf("producer was not blocked at retained-capacity limit (err=%v)", err)
	case <-time.After(50 * time.Millisecond):
	}
	dst.mu.Lock()
	dst.entered = nil
	dst.mu.Unlock()
	close(block)
	select {
	case err := <-blockedDone:
		if err != nil {
			t.Fatalf("unblocked write failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked write did not resume after drain unblocked")
	}
	// Oversized batch (> 512 KiB retained) must split cleanly and count exact payload bytes.
	oversized := make(buf.MultiBuffer, slots+16)
	for i := range oversized {
		oversized[i] = makeShort()
	}
	if err := w.WriteMultiBuffer(oversized); err != nil {
		t.Fatalf("oversized batch failed: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	wantPayload := int64(tcpAsyncThreshold) + int64(1+slots+1+len(oversized))*64
	if got := counter.Value(); got != wantPayload {
		t.Fatalf("counter = %d, want exact payload bytes %d", got, wantPayload)
	}
	if got := int64(dst.written.Len()); got != wantPayload {
		t.Fatalf("written = %d, want %d", got, wantPayload)
	}
}

type zeroWindowCancelDispatcher struct {
	testDispatcher
	onWrite func(link *buf.Link)
}

func (d *zeroWindowCancelDispatcher) DispatchLink(_ context.Context, _ xnet.Destination, link *buf.Link) error {
	d.onWrite(link)
	return nil
}

func TestHandlerZeroWindowCancellationReleasesAdmission(t *testing.T) {
	for _, tc := range []struct {
		name      string
		useCancel bool
	}{
		{"outbound Cancel aborts zero-window drain", true},
		{"handler ctx cancel aborts blocked Close drain", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dev := &partsWindowTun{window: 2 << 20}
			conns := make(chan net.Conn, 1)
			rawStack, err := NewStack(context.Background(), StackOptions{Tun: dev, MTU: 9000}, noopHandler{ch: conns})
			if err != nil {
				t.Fatal(err)
			}
			s := rawStack.(*stack)
			app := &peer{src: netip.MustParseAddrPort("198.51.100.2:41000"), dst: netip.MustParseAddrPort("44.31.250.1:5201"), window: 0xffff}
			s.Input(app.bytes(100, tcpSyn, []byte{2, 4, 0x23, 0x00, 1, 3, 3, 8}, nil))
			dev.mu.Lock()
			serverSeq := binary.BigEndian.Uint32(dev.packets[0][ipv4HeaderSize+4:])
			dev.packets = nil
			dev.mu.Unlock()
			app.ack = serverSeq + 1
			s.Input(app.bytes(101, tcpAck, nil, nil))
			conn := (<-conns).(*tcpConn)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			stalled := make(chan struct{})
			handler := &Handler{
				ctx: ctx, cancel: cancel, config: &Config{}, tun: dev,
				tcpAdmission: sessionAdmission{limit: 1, minIdle: time.Minute, finishedIdle: time.Minute},
				dispatcher: &zeroWindowCancelDispatcher{onWrite: func(link *buf.Link) {
					for range tcpAsyncThreshold / buf.Size {
						b := buf.New()
						_, _ = b.Write(make([]byte, buf.Size))
						if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
							t.Errorf("sync write: %v", err)
							return
						}
					}
					// Peer ACKs all outstanding bytes and advertises a zero TCP window.
					app.ack, app.window = serverSeq+1+tcpAsyncThreshold, 0
					s.Input(app.bytes(101, tcpAck, nil, nil))
					b := buf.New()
					_, _ = b.Write(make([]byte, buf.Size))
					if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
						t.Errorf("async write: %v", err)
						return
					}
					close(stalled)
					if tc.useCancel {
						link.Writer.(interface{ Cancel() }).Cancel()
					} else {
						_ = common.Close(link.Writer)
					}
				}},
			}
			done := make(chan struct{})
			go func() {
				handler.HandleConnection(conn, xnet.TCPDestination(xnet.LocalHostIP, 5201))
				close(done)
			}()
			<-stalled
			if !tc.useCancel {
				time.Sleep(20 * time.Millisecond)
				cancel()
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("HandleConnection blocked on zero-window drain after cancellation")
			}
			nextClock := &activity{}
			nextClock.touch()
			next := handler.tcpAdmission.acquire(nextClock, nil)
			if next == nil {
				t.Fatal("TCP admission slot was not released after cancellation")
			}
			next.release()
		})
	}
}

func TestInitRetainsDNSDependenciesForStartup(t *testing.T) {
	instance := runtime.NewInstance(t.Context())
	t.Cleanup(func() { _ = instance.Close() })
	instance.Policy = new(policy.Instance)
	client := localdns.New()
	instance.DNS = client

	ctx := proxyman.ContextWithHandler(instance.Ctx, new(proxyman.AlwaysOnInboundHandler))
	handler, err := New(ctx, new(Config))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(handler.cancel)
	if got := runtime.MustFromContext(handler.ctx).DNS; got != client {
		t.Fatalf("startup DNS client = %v, want %v", got, client)
	}
}
