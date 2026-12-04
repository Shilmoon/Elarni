package mux

import (
	"bytes"
	"context"
	goerrors "errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/pipe"
)

// Elarni: after a network change a mux connection opened on the old network may be silently dead; new
// sessions go to a new connection while the open ones drain on theirs.

// replyWait bounds the wait for an echo. A dead carrier gives none at all: nothing here times it out.
const replyWait = 2 * time.Second

// echoDispatcher is the mux server's side: each session gets back what it sent. Closing the writer it
// sends on ends gives the server's end of that session.
type echoDispatcher struct{ ends chan *pipe.Writer }

func (*echoDispatcher) Type() interface{} { return routing.DispatcherType() }
func (*echoDispatcher) Start() error      { return nil }
func (*echoDispatcher) Close() error      { return nil }
func (d *echoDispatcher) Dispatch(context.Context, net.Destination) (*transport.Link, error) {
	r, w := pipe.New(pipe.WithoutSizeLimit())
	select {
	case d.ends <- w:
	default:
	}
	return &transport.Link{Reader: r, Writer: w}, nil
}

func (*echoDispatcher) DispatchLink(context.Context, net.Destination, *transport.Link) error {
	return goerrors.New("not used")
}

// testCarrier is one connection to the mux server; a silent one drops everything both ways, as a path a
// network change left behind.
type testCarrier struct {
	silent     atomic.Bool
	holdUpload atomic.Pointer[uploadGate]
	closed     chan struct{}
}

type uploadGate struct {
	paused  chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *testCarrier) relay(from buf.Reader, to buf.Writer) {
	for {
		if g := c.holdUpload.Load(); g != nil {
			g.once.Do(func() { close(g.paused) })
			<-g.release
		}
		mb, err := from.ReadMultiBuffer()
		if err != nil {
			if goerrors.Is(err, io.EOF) {
				common.Close(to)
			} else {
				common.Interrupt(to)
			}
			return
		}
		if c.silent.Load() {
			buf.ReleaseMulti(mb)
			continue
		}
		if err := to.WriteMultiBuffer(mb); err != nil {
			common.Interrupt(from)
			return
		}
	}
}

// testServer is an outbound whose every Process is a new connection to an echoing mux server.
type testServer struct {
	open       atomic.Int32 // connections whose Process has not returned
	mu         sync.Mutex
	carriers   []*testCarrier
	sessions   echoDispatcher     // its ends, when made, gets the server's side of the first sessions
	dispatcher routing.Dispatcher // optional override for sessions
}

func (s *testServer) Process(ctx context.Context, link *transport.Link, _ internet.Dialer) error {
	c := &testCarrier{closed: make(chan struct{})}
	s.mu.Lock()
	s.carriers = append(s.carriers, c)
	s.mu.Unlock()
	s.open.Add(1)
	defer func() {
		s.open.Add(-1)
		close(c.closed)
	}()
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	dispatcher := s.dispatcher
	if dispatcher == nil {
		dispatcher = &s.sessions
	}
	server, err := NewServerWorker(context.Background(), dispatcher, &transport.Link{Reader: upReader, Writer: downWriter})
	if err != nil {
		return err
	}
	defer server.Close()
	// A connection ends both ways at once. Wait for the server worker to drain upWriter on EOF.
	go func() {
		c.relay(link.Reader, upWriter)
		<-server.WaitClosed()
		downReader.Interrupt()
	}()
	c.relayDown(downReader, link.Writer)
	return nil
}

func (c *testCarrier) relayDown(from buf.Reader, to buf.Writer) {
	for {
		mb, err := from.ReadMultiBuffer()
		if err != nil {
			if goerrors.Is(err, io.EOF) {
				common.Close(to)
			} else {
				common.Interrupt(to)
			}
			return
		}
		if c.silent.Load() {
			buf.ReleaseMulti(mb)
			continue
		}
		if err := to.WriteMultiBuffer(mb); err != nil {
			common.Interrupt(from)
			return
		}
	}
}

func (s *testServer) carrier(t *testing.T, i int) *testCarrier {
	t.Helper()
	deadline := time.Now().Add(replyWait)
	for {
		s.mu.Lock()
		n := len(s.carriers)
		var c *testCarrier
		if i < n {
			c = s.carriers[i]
		}
		s.mu.Unlock()
		if c != nil {
			return c
		}
		if time.Now().After(deadline) {
			t.Fatalf("connection %d was never opened (%d opened)", i, n)
		}
		time.Sleep(time.Millisecond)
	}
}

func (s *testServer) dials() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.carriers)
}

// dialingManager is the mux of a proxy outbound, as app/proxyman/outbound builds it.
func dialingManager(server *testServer) (*ClientManager, *IncrementalWorkerPicker) {
	picker := &IncrementalWorkerPicker{Factory: &DialingWorkerFactory{
		Proxy:    server,
		Strategy: ClientStrategy{MaxConcurrency: 8, MaxConnection: 1024},
	}}
	return &ClientManager{Enabled: true, Picker: picker}, picker
}

// appSession is one app connection carried in a mux session.
type appSession struct {
	upload   *pipe.Writer
	download *pipe.Reader
	link     *transport.Link
}

func newAppSession() *appSession {
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	return &appSession{upload: upWriter, download: downReader, link: &transport.Link{Reader: upReader, Writer: downWriter}}
}

func sessionContext() context.Context {
	return session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, 443)}})
}

func openSession(t *testing.T, m *ClientManager) *appSession {
	t.Helper()
	s := newAppSession()
	if err := m.Dispatch(sessionContext(), s.link); err != nil {
		t.Fatal(err)
	}
	return s
}

// exchange sends message and reports whether its echo came back in time.
func (s *appSession) exchange(t *testing.T, message string) bool {
	t.Helper()
	if err := s.upload.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte(message))}); err != nil {
		t.Fatal(err)
	}
	var got []byte
	deadline := time.Now().Add(replyWait)
	for len(got) < len(message) {
		left := time.Until(deadline)
		if left <= 0 {
			return false
		}
		mb, err := s.download.ReadMultiBufferTimeout(left)
		if err != nil {
			return false
		}
		for _, b := range mb {
			got = append(got, b.Bytes()...)
		}
		buf.ReleaseMulti(mb)
	}
	if !bytes.Equal(got, []byte(message)) {
		t.Fatalf("echo %q, want %q", got, message)
	}
	return true
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(replyWait)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		time.Sleep(time.Millisecond)
	}
}

func openWorkers(p *IncrementalWorkerPicker) int {
	p.access.Lock()
	defer p.access.Unlock()
	n := 0
	for _, w := range p.workers {
		if !w.Closed() {
			n++
		}
	}
	return n
}

// A new session after a network change goes to a new connection: the old one may be dead, and a session on
// it waited for its timeout.
func TestPathChangeSendsNewSessionsToANewConnection(t *testing.T) {
	server := &testServer{}
	m, _ := dialingManager(server)
	held := openSession(t, m)
	if !held.exchange(t, "first") {
		t.Fatal("no echo before the change")
	}
	server.carrier(t, 0).silent.Store(true) // the old network is gone under it
	internet.SocketPathChanged()

	start := time.Now()
	second := openSession(t, m)
	if !second.exchange(t, "second") {
		t.Fatalf("the session opened after the change got no reply in %v (connections dialed: %d)", time.Since(start), server.dials())
	}
	if n := server.dials(); n != 2 {
		t.Fatalf("%d connections dialed, want 2", n)
	}
}

// A session open across the change keeps its connection while that one works, and the connection ends with
// its last session, whichever side ends it.
func TestPathChangeLetsOpenSessionsDrain(t *testing.T) {
	for _, end := range []struct {
		name string
		do   func(app *appSession, server *pipe.Writer)
	}{
		{"by the app", func(app *appSession, _ *pipe.Writer) { app.upload.Close() }},
		// The server then sends nothing more: only the client can end the connection.
		{"by the server", func(_ *appSession, server *pipe.Writer) { server.Close() }},
	} {
		t.Run(end.name, func(t *testing.T) {
			server := &testServer{sessions: echoDispatcher{ends: make(chan *pipe.Writer, 1)}}
			m, picker := dialingManager(server)
			held := openSession(t, m)
			if !held.exchange(t, "before") {
				t.Fatal("no echo before the change")
			}
			serverSide := <-server.sessions.ends
			picker.access.Lock()
			old := picker.workers[0]
			picker.access.Unlock()

			internet.SocketPathChanged()
			for i := 0; i < 3; i++ {
				if !held.exchange(t, "after") {
					t.Fatalf("exchange %d after the change got no echo", i)
				}
			}
			if old.Closed() {
				t.Fatal("the change closed a connection with an open session")
			}
			if n := server.open.Load(); n != 1 {
				t.Fatalf("%d connections open, want 1", n)
			}

			end.do(held, serverSide)
			select {
			case <-old.WaitClosed():
			case <-time.After(replyWait):
				t.Fatal("the worker the change left behind stayed open after its last session ended")
			}
			select {
			case <-server.carrier(t, 0).closed:
			case <-time.After(replyWait):
				t.Fatal("the outbound of that worker kept its connection")
			}
		})
	}
}

// signalAfterPick reports a network change right after its first pick: the worker it picked meets the
// change before it takes the session.
type signalAfterPick struct {
	WorkerPicker
	once sync.Once
}

func (p *signalAfterPick) PickAvailable() (*ClientWorker, error) {
	w, err := p.WorkerPicker.PickAvailable()
	p.once.Do(internet.SocketPathChanged)
	return w, err
}

// A worker picked before the change takes no session after it.
func TestPathChangeBetweenPickAndSessionGoesToANewConnection(t *testing.T) {
	t.Run("pick then dispatch", func(t *testing.T) {
		server := &testServer{}
		m, picker := dialingManager(server)
		held := openSession(t, m)
		if !held.exchange(t, "first") {
			t.Fatal("no echo before the change")
		}
		server.carrier(t, 0).silent.Store(true)

		racing := &ClientManager{Enabled: true, Picker: &signalAfterPick{WorkerPicker: picker}}
		second := openSession(t, racing)
		if !second.exchange(t, "second") {
			t.Fatalf("the session picked before the change got no reply (connections dialed: %d)", server.dials())
		}
		if n := server.dials(); n != 2 {
			t.Fatalf("%d connections dialed, want 2", n)
		}
	})
	t.Run("check then allocate", func(t *testing.T) {
		server := &testServer{}
		m, picker := dialingManager(server)
		held := openSession(t, m)
		if !held.exchange(t, "first") {
			t.Fatal("no echo before the change")
		}
		w, err := picker.PickAvailable()
		if err != nil {
			t.Fatal(err)
		}
		if w.IsFull() {
			t.Fatal("the worker is full before the change")
		}
		internet.SocketPathChanged()
		s := newAppSession()
		if got := w.sessionManager.Allocate(&w.strategy, s.link.Reader, s.link.Writer); got != nil {
			t.Fatalf("the worker that passed the check before the change took session %d after it", got.ID)
		}
	})
}

// staticPicker always picks its one worker, as a reverse portal's picker does: it cannot open another.
type staticPicker struct{ worker *ClientWorker }

func (p staticPicker) PickAvailable() (*ClientWorker, error) { return p.worker, nil }

// A worker over a connection mux did not dial (a reverse portal's) stays in use after a change.
func TestPathChangeKeepsWorkersItCannotReplace(t *testing.T) {
	server := &testServer{}
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	go server.Process(context.Background(), &transport.Link{Reader: upReader, Writer: downWriter}, nil)
	worker, err := NewClientWorker(transport.Link{Reader: downReader, Writer: upWriter}, ClientStrategy{})
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	m := &ClientManager{Picker: staticPicker{worker}}
	first := openSession(t, m)
	if !first.exchange(t, "first") {
		t.Fatal("no echo before the change")
	}

	internet.SocketPathChanged()
	if worker.IsFull() {
		t.Fatal("the change made the static worker refuse sessions")
	}
	second := openSession(t, m)
	if !second.exchange(t, "second") {
		t.Fatal("the session opened after the change got no reply")
	}
	first.upload.Close()
	second.upload.Close()
	waitFor(t, "the sessions did not end", func() bool { return worker.ActiveConnections() == 0 })
	time.Sleep(50 * time.Millisecond) // a drained worker would close at once
	if worker.Closed() {
		t.Fatal("the static worker closed after its sessions ended")
	}
	if n := server.dials(); n != 1 {
		t.Fatalf("%d connections, want 1", n)
	}
}

// Changes in a burst, with sessions opening and ending among them, leave no idle connection behind.
func TestPathChangeBurstLeavesNoIdleConnections(t *testing.T) {
	server := &testServer{}
	m, picker := dialingManager(server)
	var previous *appSession
	for i := 0; i < 10; i++ {
		s := openSession(t, m)
		if !s.exchange(t, "round") {
			t.Fatalf("round %d got no echo", i)
		}
		for j := 0; j < 3; j++ {
			internet.SocketPathChanged()
		}
		if previous != nil {
			previous.upload.Close()
		}
		previous = s
	}
	previous.upload.Close()
	for i := 0; i < 20; i++ {
		internet.SocketPathChanged()
	}
	waitFor(t, "connections the changes left behind stayed open", func() bool { return server.open.Load() <= 1 })
	if n := openWorkers(picker); n > 1 {
		t.Fatalf("%d workers open, want at most 1", n)
	}

	s := openSession(t, m)
	if !s.exchange(t, "after the burst") {
		t.Fatal("the session after the burst got no echo")
	}
	s.upload.Close()
	picker.access.Lock()
	n := len(picker.workers)
	picker.access.Unlock()
	if n > 2 {
		t.Fatalf("the picker keeps %d workers, want at most 2", n)
	}
}

// uploadSink records every byte received by the server-side destination and the error that ended it.
type uploadSink struct {
	started chan struct{}
	done    chan uploadResult
}

type uploadResult struct {
	data []byte
	err  error
}

func (*uploadSink) Type() interface{} { return routing.DispatcherType() }
func (*uploadSink) Start() error      { return nil }
func (*uploadSink) Close() error      { return nil }
func (d *uploadSink) Dispatch(context.Context, net.Destination) (*transport.Link, error) {
	upR, upW := pipe.New(pipe.WithoutSizeLimit())
	downR, downW := pipe.New(pipe.WithoutSizeLimit())
	select {
	case d.started <- struct{}{}:
	default:
	}
	go func() {
		var got []byte
		for {
			mb, err := upR.ReadMultiBuffer()
			for _, b := range mb {
				got = append(got, b.Bytes()...)
			}
			buf.ReleaseMulti(mb)
			if err != nil {
				common.Close(downW)
				d.done <- uploadResult{data: got, err: err}
				return
			}
		}
	}()
	return &transport.Link{Reader: downR, Writer: upW}, nil
}

func (*uploadSink) DispatchLink(context.Context, net.Destination, *transport.Link) error {
	return goerrors.New("not used")
}

// When the last session of a retired worker finishes uploading and closes, its final bytes and End frame
// buffered in the uplink pipe still reach the server cleanly instead of being discarded by Interrupt.
func TestDrainedRetiredWorkerDeliversBufferedUpload(t *testing.T) {
	sink := &uploadSink{
		started: make(chan struct{}, 1),
		done:    make(chan uploadResult, 1),
	}
	server := &testServer{dispatcher: sink}
	m, picker := dialingManager(server)
	s := openSession(t, m)

	prefix := []byte("hello-")
	if err := s.upload.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(prefix)}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sink.started:
	case <-time.After(replyWait):
		t.Fatal("server session did not start")
	}

	picker.access.Lock()
	old := picker.workers[0]
	picker.access.Unlock()
	carrier := server.carrier(t, 0)

	// Retire the worker, then hold the carrier's uplink reader so the final upload and End frame sit
	// buffered in the 64 KB uplink pipe when the worker drains and closes.
	internet.SocketPathChanged()
	gate := &uploadGate{paused: make(chan struct{}), release: make(chan struct{})}
	carrier.holdUpload.Store(gate)
	// Send one byte to advance relay out of ReadMultiBuffer and onto gate.release.
	trigger := []byte("!")
	if err := s.upload.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(trigger)}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-gate.paused:
	case <-time.After(replyWait):
		t.Fatal("carrier did not pause before final upload")
	}

	tail := bytes.Repeat([]byte("abcdefgh"), 4*1024) // 32 KB (< 64 KB uplink pipe)
	if err := s.upload.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(tail)}); err != nil {
		t.Fatal(err)
	}
	if err := s.upload.Close(); err != nil {
		t.Fatal(err)
	}

	// Wait until the worker has drained and closed the uplink while the carrier is still paused.
	select {
	case <-old.WaitClosed():
	case <-time.After(replyWait):
		t.Fatal("retired worker did not close after its last session ended")
	}

	// Release the carrier: all buffered bytes and the End frame must still reach the server.
	close(gate.release)

	select {
	case res := <-sink.done:
		if !goerrors.Is(res.err, io.EOF) {
			t.Fatalf("server upload ended with %v, want clean io.EOF", res.err)
		}
		want := append(append(append([]byte(nil), prefix...), trigger...), tail...)
		if !bytes.Equal(res.data, want) {
			t.Fatalf("server received %d bytes, want %d", len(res.data), len(want))
		}
	case <-time.After(replyWait):
		t.Fatal("server never received the drained upload")
	}

	select {
	case <-carrier.closed:
	case <-time.After(replyWait):
		t.Fatal("carrier stayed open after drained upload completed")
	}
}
