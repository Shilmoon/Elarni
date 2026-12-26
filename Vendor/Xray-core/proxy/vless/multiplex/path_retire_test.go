package multiplex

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
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/pipe"
)

// Elarni: after a network change a mux connection opened on the old network may be silently dead; new
// sessions go to a new connection while the open ones drain on theirs.

// replyWait bounds the wait for an echo. A dead carrier gives none at all: nothing here times it out.
const replyWait = 2 * time.Second

// dispatchFunc is what a server worker hands its sessions to.
type dispatchFunc = func(context.Context, net.Destination, *transport.Link) error

// echoDispatcher is the mux server's side: each session gets back what it sent. Closing the writer it
// sends on ends gives the server's end of that session.
type echoDispatcher struct{ ends chan buf.Writer }

func (d *echoDispatcher) dispatch(_ context.Context, _ net.Destination, link *transport.Link) error {
	select {
	case d.ends <- link.Writer:
	default:
	}
	_ = buf.Copy(link.Reader, link.Writer)
	return common.Close(link.Writer)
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

func (c *testCarrier) relay(from buf.Reader, to buf.Writer, up bool) {
	for {
		if g := c.holdUpload.Load(); up && g != nil {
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

// testServer opens carriers, each of which is a new connection to an echoing mux server.
type testServer struct {
	conns    atomic.Int32 // connections that have not ended
	mu       sync.Mutex
	carriers []*testCarrier
	sessions echoDispatcher // its ends, when made, gets the server's side of the first sessions
	dispatch dispatchFunc   // optional override for sessions
}

func (s *testServer) open(ctx context.Context) (context.Context, *transport.Link, error) {
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	go s.serve(&transport.Link{Reader: upReader, Writer: downWriter})
	return ctx, &transport.Link{Reader: downReader, Writer: upWriter}, nil
}

// serve is a connection over link until that ends.
func (s *testServer) serve(link *transport.Link) {
	c := &testCarrier{closed: make(chan struct{})}
	s.mu.Lock()
	s.carriers = append(s.carriers, c)
	s.mu.Unlock()
	s.conns.Add(1)
	defer func() {
		s.conns.Add(-1)
		close(c.closed)
	}()
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	dispatch := s.dispatch
	if dispatch == nil {
		dispatch = s.sessions.dispatch
	}
	server := NewServerWorker(context.Background(), dispatch, &transport.Link{Reader: upReader, Writer: downWriter})
	defer server.Close()
	// A connection ends both ways at once. Wait for the server worker to drain upWriter on EOF.
	go func() {
		c.relay(link.Reader, upWriter, true)
		<-server.WaitClosed()
		downReader.Interrupt()
	}()
	c.relay(downReader, link.Writer, false)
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

// dialingPool is the mux of a proxy outbound, as NewClient builds it.
func dialingPool(t *testing.T, server *testServer) *Pool {
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	return NewPool(ctx, ClientStrategy{MaxConcurrency: 8, MaxConnection: 1024}, server.open)
}

// admitFunc is how a session gets its carrier: Pool.Admit, or of one worker workerAdmit.
type admitFunc = func(context.Context, *Session) error

func workerAdmit(w *ClientWorker) admitFunc {
	return func(ctx context.Context, s *Session) error {
		if !w.TryAdmit(ctx, s) {
			return goerrors.New("the worker takes no session")
		}
		return nil
	}
}

// dispatched is a flow that is carried in a mux session.
type dispatched struct {
	session *Session
	over    chan struct{} // closed once the outbound has ended the app's side
}

// dispatchFlow runs Dispatch as an outbound does, until the session has its carrier, and ends the app's side after it,
// as the outbound's handler does (app/proxyman/outbound/handler.go).
func dispatchFlow(ctx context.Context, link *transport.Link, admit admitFunc) (*dispatched, error) {
	d := &dispatched{over: make(chan struct{})}
	admitted := make(chan error, 1)
	go func() {
		defer close(d.over)
		err := Dispatch(ctx, link, func(ctx context.Context, s *Session) error {
			err := admit(ctx, s)
			d.session = s
			admitted <- err
			return err
		})
		var deferred interface{ Failed() bool }
		if err == nil || goerrors.As(err, &deferred) && !deferred.Failed() {
			common.Close(link.Writer)
		} else {
			pipe.FailReply(ctx, link.Writer)
		}
		common.Interrupt(link.Reader)
	}()
	return d, <-admitted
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

func openSession(t *testing.T, admit admitFunc) *appSession {
	t.Helper()
	s := newAppSession()
	if _, err := dispatchFlow(sessionContext(), s.link, admit); err != nil {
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

func openWorkers(p *Pool) int {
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

func firstWorker(p *Pool) *ClientWorker {
	p.access.Lock()
	defer p.access.Unlock()
	return p.workers[0]
}

// A new session after a network change goes to a new connection: the old one may be dead, and a session on
// it waited for its timeout.
func TestPathChangeSendsNewSessionsToANewConnection(t *testing.T) {
	server := &testServer{}
	p := dialingPool(t, server)
	held := openSession(t, p.Admit)
	if !held.exchange(t, "first") {
		t.Fatal("no echo before the change")
	}
	server.carrier(t, 0).silent.Store(true) // the old network is gone under it
	internet.SocketPathChanged()

	start := time.Now()
	second := openSession(t, p.Admit)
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
		do   func(app *appSession, server buf.Writer)
	}{
		{"by the app", func(app *appSession, _ buf.Writer) { app.upload.Close() }},
		// The server then sends nothing more: only the client can end the connection.
		{"by the server", func(_ *appSession, server buf.Writer) { common.Close(server) }},
	} {
		t.Run(end.name, func(t *testing.T) {
			server := &testServer{sessions: echoDispatcher{ends: make(chan buf.Writer, 1)}}
			p := dialingPool(t, server)
			held := openSession(t, p.Admit)
			if !held.exchange(t, "before") {
				t.Fatal("no echo before the change")
			}
			serverSide := <-server.sessions.ends
			old := firstWorker(p)

			internet.SocketPathChanged()
			for i := 0; i < 3; i++ {
				if !held.exchange(t, "after") {
					t.Fatalf("exchange %d after the change got no echo", i)
				}
			}
			if old.Closed() {
				t.Fatal("the change closed a connection with an open session")
			}
			if n := server.conns.Load(); n != 1 {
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

// A worker that was there before the change takes no session after it.
func TestPathChangeBetweenPickAndSessionGoesToANewConnection(t *testing.T) {
	t.Run("session then admission", func(t *testing.T) {
		server := &testServer{}
		p := dialingPool(t, server)
		held := openSession(t, p.Admit)
		if !held.exchange(t, "first") {
			t.Fatal("no echo before the change")
		}
		server.carrier(t, 0).silent.Store(true)

		second := openSession(t, func(ctx context.Context, s *Session) error {
			internet.SocketPathChanged()
			return p.Admit(ctx, s)
		})
		if !second.exchange(t, "second") {
			t.Fatalf("the session made before the change got no reply (connections dialed: %d)", server.dials())
		}
		if n := server.dials(); n != 2 {
			t.Fatalf("%d connections dialed, want 2", n)
		}
	})
	t.Run("pick then admission", func(t *testing.T) {
		server := &testServer{}
		p := dialingPool(t, server)
		held := openSession(t, p.Admit)
		if !held.exchange(t, "first") {
			t.Fatal("no echo before the change")
		}
		w := firstWorker(p)
		if !openSession(t, workerAdmit(w)).exchange(t, "second") {
			t.Fatal("the worker takes no session before the change")
		}
		internet.SocketPathChanged()
		if s := NewSession(sessionContext(), newAppSession().link); w.TryAdmit(sessionContext(), s) {
			t.Fatalf("the worker that was picked before the change took session %d after it", s.ID)
		}
	})
	// The connection may hang on the network that is gone. Its own session stays with it, the ones that wait go to a new one.
	t.Run("while the connection opens", func(t *testing.T) {
		server := &testServer{}
		opens, release := make(chan struct{}, 2), make(chan struct{})
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		var dials atomic.Int32
		p := NewPool(ctx, ClientStrategy{MaxConcurrency: 8, MaxConnection: 1024}, func(ctx context.Context) (context.Context, *transport.Link, error) {
			if dials.Add(1) == 1 {
				opens <- struct{}{}
				<-release
			}
			return server.open(ctx)
		})
		first, second := newAppSession(), newAppSession()
		admitted := make(chan error, 2)
		dispatch := func(s *appSession) {
			_, err := dispatchFlow(sessionContext(), s.link, p.Admit)
			admitted <- err
		}
		go dispatch(first)
		<-opens
		go dispatch(second)
		time.Sleep(20 * time.Millisecond) // it waits for the first one's connection
		internet.SocketPathChanged()
		if !second.exchange(t, "second") {
			t.Fatal("the session that waited for the old network's connection got no reply")
		}
		close(release)
		if !first.exchange(t, "first") {
			t.Fatal("the session whose connection was opening lost it")
		}
		for range 2 {
			if err := <-admitted; err != nil {
				t.Fatal(err)
			}
		}
		if !openSession(t, p.Admit).exchange(t, "third") || dials.Load() != 2 || openWorkers(p) != 1 {
			t.Fatalf("%d connections dialed and %d in the pool, want 2 and 1", dials.Load(), openWorkers(p))
		}
		first.upload.Close()
		waitFor(t, "the connection of the old network stayed open", func() bool { return server.conns.Load() == 1 })
	})
}

// A worker over a connection mux did not dial (a reverse portal's) stays in use after a change.
func TestPathChangeKeepsWorkersItCannotReplace(t *testing.T) {
	server := &testServer{}
	ctx, link, _ := server.open(context.Background())
	worker := NewClientWorker(ctx, *link, ClientStrategy{})
	defer worker.Close()
	first := openSession(t, workerAdmit(worker))
	if !first.exchange(t, "first") {
		t.Fatal("no echo before the change")
	}

	internet.SocketPathChanged()
	second := openSession(t, workerAdmit(worker))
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
	p := dialingPool(t, server)
	var previous *appSession
	for i := 0; i < 10; i++ {
		s := openSession(t, p.Admit)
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
	waitFor(t, "connections the changes left behind stayed open", func() bool { return server.conns.Load() <= 1 })
	if n := openWorkers(p); n > 1 {
		t.Fatalf("%d workers open, want at most 1", n)
	}

	s := openSession(t, p.Admit)
	if !s.exchange(t, "after the burst") {
		t.Fatal("the session after the burst got no echo")
	}
	s.upload.Close()
	p.access.Lock()
	n := len(p.workers)
	p.access.Unlock()
	if n > 2 {
		t.Fatalf("the pool keeps %d workers, want at most 2", n)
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

func (d *uploadSink) dispatch(_ context.Context, _ net.Destination, link *transport.Link) error {
	select {
	case d.started <- struct{}{}:
	default:
	}
	var got []byte
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		for _, b := range mb {
			got = append(got, b.Bytes()...)
		}
		buf.ReleaseMulti(mb)
		if err != nil {
			common.Close(link.Writer)
			d.done <- uploadResult{data: got, err: err}
			return nil
		}
	}
}

// When the last session of a retired worker finishes uploading and closes, its final bytes and End frame
// buffered in the uplink pipe still reach the server cleanly instead of being discarded by Interrupt.
func TestDrainedRetiredWorkerDeliversBufferedUpload(t *testing.T) {
	sink := &uploadSink{
		started: make(chan struct{}, 1),
		done:    make(chan uploadResult, 1),
	}
	server := &testServer{dispatch: sink.dispatch}
	p := dialingPool(t, server)
	s := openSession(t, p.Admit)

	prefix := []byte("hello-")
	if err := s.upload.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(prefix)}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sink.started:
	case <-time.After(replyWait):
		t.Fatal("server session did not start")
	}

	old := firstWorker(p)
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
