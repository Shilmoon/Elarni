package tun

import (
	"context"
	"io"
	stdnet "net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	applog "github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// windowLink is a device with a queue that holds a large window, as Wintun's: replies go to the app through the
// queue of TCPWriter.
type windowLink struct{ *link }

func (windowLink) Window() int32 { return 1 << 20 }

// dialAsOnWindows is dialThroughTun over such a device, for apps whose system takes 64 KiB that they have not read.
func dialAsOnWindows(t *testing.T, handler *Handler) func(port uint16) (*gonet.TCPConn, error) {
	t.Helper()
	fixed := tcpip.TCPModerateReceiveBufferOption(false)
	dial := connectThroughDevice(t, handler, func(l *link) Tun { return windowLink{l} },
		&tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: 64 << 10, Max: 64 << 10}, &fixed)
	return func(port uint16) (*gonet.TCPConn, error) {
		conn, _, err := dial(port)
		if err == nil {
			t.Cleanup(func() { conn.Close() })
			conn.SetDeadline(time.Now().Add(30 * time.Second))
		}
		return conn, err
	}
}

const (
	// A reply of slowReply bytes of which the app read slowRead fits into the queue and the app's system.
	slowReply = 400 << 10
	slowRead  = 100 << 10
)

// readAll reads what is left of a reply and tells how it ended.
func readAll(t *testing.T, conn io.Reader, left int) error {
	t.Helper()
	rest, err := io.ReadAll(conn)
	if err == nil && len(rest) != left {
		t.Errorf("the app got the end of the reply after %d of the last %d bytes", len(rest), left)
	}
	return err
}

// writesReply is an outbound that sends a whole reply once ready has seen its writer, and closes it.
type writesReply struct {
	routing.Dispatcher
	ready func(*TCPWriter)
	ended chan struct{} // if set, gets one for each app that ends its side
}

func (d writesReply) DispatchLink(_ context.Context, _ net.Destination, link *transport.Link) error {
	if d.ready != nil {
		d.ready(link.Writer.(*TCPWriter))
	}
	if d.ended != nil {
		go func() {
			for {
				mb, err := link.Reader.ReadMultiBuffer()
				buf.ReleaseMulti(mb)
				if err != nil {
					d.ended <- struct{}{}
					return
				}
			}
		}()
	}
	for range slowReply / buf.Size {
		if err := link.Writer.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, buf.Size))); err != nil {
			return err
		}
	}
	return common.Close(link.Writer)
}

// Close waits for an app as long as it goes on reading, however long the whole reply takes, and gives up an app
// that stopped.
func TestTheLimitForASlowAppCountsFromItsLastRead(t *testing.T) {
	const idle = 20 * time.Millisecond
	t.Run("reads on", func(t *testing.T) {
		var checks atomic.Int32
		read := make(chan struct{}, 1)
		conn, err := dialAsOnWindows(t, &Handler{dispatcher: writesReply{ready: func(w *TCPWriter) {
			taken := w.Taken
			w.Idle = idle
			// The app reads a little for each look at how far it is.
			w.Taken = func() uint32 {
				checks.Add(1)
				before := taken()
				for deadline := time.Now().Add(10 * time.Second); taken() == before && w.Draining() && time.Now().Before(deadline); {
					select {
					case read <- struct{}{}:
					default:
					}
					time.Sleep(time.Millisecond)
				}
				return taken()
			}
		}}})(40000)
		if err != nil {
			t.Fatal(err)
		}
		got, part := 0, make([]byte, 8<<10)
		for {
			if got >= slowRead {
				select {
				case <-read:
				case <-time.After(2 * idle): // all is with the app's system
				}
			}
			n, err := conn.Read(part)
			got += n
			if err != nil {
				if err != io.EOF || got != slowReply {
					t.Errorf("got %d of %d bytes, then %v", got, slowReply, err)
				}
				break
			}
		}
		if checks.Load() < 3 {
			t.Errorf("the reply took %d checks of the limit, too few to tell", checks.Load())
		}
	})
	t.Run("stopped", func(t *testing.T) {
		conn, err := dialAsOnWindows(t, &Handler{replyIdle: idle, dispatcher: writesReply{}})(40000)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(conn, make([]byte, slowRead)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * idle)
		if err := readAll(t, conn, slowReply-slowRead); !isAppReset(err) {
			t.Errorf("the reply ended with %v; want a reset", err)
		}
	})
}

// A full table keeps a connection whose app reads on, however long one write to it takes and also when the app has
// ended its side, and replaces one whose app has stopped.
func TestAFullTableKeepsAnAppThatReadsOn(t *testing.T) {
	open := func(t *testing.T) (dial func(uint16) (*gonet.TCPConn, error), first *gonet.TCPConn, quietFor func(time.Duration), clock *activity, ended chan struct{}) {
		ended = make(chan struct{}, 2)
		handler := &Handler{dispatcher: writesReply{ended: ended},
			tcpAdmission: sessionAdmission{limit: 1, minIdle: sessionEvictIdle, finishedIdle: tcpFinishedIdle}}
		dial = dialAsOnWindows(t, handler)
		first, err := dial(40000)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(first, make([]byte, slowRead)); err != nil {
			t.Fatal(err)
		}
		handler.tcpAdmission.mu.Lock()
		defer handler.tcpAdmission.mu.Unlock()
		for session := range handler.tcpAdmission.sessions {
			clock = session.clock
		}
		return dial, first, func(d time.Duration) { clock.last.Store(time.Now().Add(-d).UnixNano()) }, clock, ended
	}
	t.Run("reads on", func(t *testing.T) {
		dial, first, quietFor, clock, ended := open(t)
		quietFor(2 * sessionEvictIdle)
		part := 32 << 10
		if _, err := io.ReadFull(first, make([]byte, part)); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(5 * time.Second); clock.idle() > sessionEvictIdle; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("what the app took does not count as activity")
			}
		}
		if _, err := dial(40001); err == nil {
			t.Error("the full table replaced a connection whose app reads on")
		}
		first.CloseWrite()
		<-ended
		quietFor(2 * tcpFinishedIdle)
		if _, err := dial(40002); err == nil {
			t.Error("the full table took a connection whose app has yet to read the reply for a finished one")
		}
		if err := readAll(t, first, slowReply-slowRead-part); err != nil {
			t.Errorf("the reply ended with %v", err)
		}
	})
	t.Run("stopped", func(t *testing.T) {
		dial, first, quietFor, _, _ := open(t)
		for port, deadline := uint16(40001), time.Now().Add(5*time.Second); ; port++ {
			quietFor(2 * sessionEvictIdle)
			if _, err := dial(port); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the full table refused a new connection while it held one whose app had stopped")
			}
		}
		if err := readAll(t, first, slowReply-slowRead); !isAppReset(err) {
			t.Errorf("the reply ended with %v; want a reset", err)
		}
	})
}

// slowCore is a core with the app's policy, two direct outbounds and a blocking one. Its dispatcher sends every
// connection to a server that sends a reply and its end at once.
type slowCore struct {
	*dispatcher.DefaultDispatcher
	instance *core.Instance
	server   net.Destination
	released chan int // the outbound let go of a connection to the server, which had got this many bytes
}

func newSlowCore(t *testing.T, rules ...*router.RoutingRule) *slowCore {
	t.Helper()
	listener, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	s := &slowCore{server: net.DestinationFromAddr(listener.Addr()), released: make(chan int, 8)}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.ReadFull(conn, make([]byte, len("request")))
				_, _ = conn.Write(make([]byte, slowReply))
				_ = conn.(*stdnet.TCPConn).CloseWrite()
				n, _ := io.Copy(io.Discard, conn)
				s.released <- int(n)
			}()
		}
	}()
	direct := serial.ToTypedMessage(&freedom.Config{})
	s.instance, err = core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&applog.Config{}),
			serial.ToTypedMessage(&policy.Config{Level: map[uint32]*policy.Policy{0: {Timeout: &policy.Policy_Timeout{
				ConnectionIdle: &policy.Second{Value: 300}, UplinkOnly: &policy.Second{Value: 1}, DownlinkOnly: &policy.Second{Value: 0},
			}}}}),
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&router.Config{Rule: rules}),
		},
		Outbound: []*core.OutboundHandlerConfig{{Tag: "direct", ProxySettings: direct}, {Tag: "other", ProxySettings: direct},
			{Tag: "block", ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Block, Delay: &freedom.Range{}}}})}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.instance.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.instance.Close() })
	s.DefaultDispatcher = s.instance.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher)
	return s
}

func (s *slowCore) DispatchLink(ctx context.Context, _ net.Destination, link *transport.Link) error {
	if session.InboundFromContext(ctx).Source.Port%2 == 0 {
		// as for an inbound whose users are counted
		link.Writer = &dispatcher.SizeStatWriter{Counter: &testCounter{}, Writer: link.Writer}
	}
	return s.DefaultDispatcher.DispatchLink(ctx, s.server, link)
}

// tun starts a TUN in front of the core, as the app does, and returns how an app asks the server for a reply
// through it, of which it reads the first part.
func (s *slowCore) tun(t *testing.T) (handler *Handler, ask func(port uint16) *gonet.TCPConn) {
	t.Helper()
	created, err := core.CreateObject(s.instance, &Config{Name: "test", MTU: 1500})
	if err != nil {
		t.Fatal(err)
	}
	handler = created.(*Handler)
	handler.cancel()
	handler.dispatcher = s
	dial := dialAsOnWindows(t, handler)
	handler.ctx, handler.cancel = context.WithCancel(context.Background())
	return handler, func(port uint16) *gonet.TCPConn {
		t.Helper()
		conn, err := dial(port)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte("request")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(conn, make([]byte, slowRead)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
}

// letGo waits until the outbounds of n connections let go of the server, which got nothing after the requests.
func (s *slowCore) letGo(t *testing.T, n int) {
	t.Helper()
	for range n {
		select {
		case got := <-s.released:
			if got != 0 {
				t.Errorf("the server got %d bytes after the request", got)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the outbound still holds its connection to the server")
		}
	}
}

// open waits until the core has n open connections.
func (s *slowCore) open(t *testing.T, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); len(s.OpenConnectionsSnapshot()) != n; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Errorf("%d connections are open, want %d", len(s.OpenConnectionsSnapshot()), n)
			return
		}
	}
}

// noMoreGoroutines waits until there are no more of them than before.
func noMoreGoroutines(t *testing.T, before int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			stacks := make([]byte, 1<<20)
			t.Fatalf("%d goroutines, %d before\n%s", runtime.NumGoroutine(), before, stacks[:runtime.Stack(stacks, true)])
		}
	}
}

// A server that closes right after its reply is done with before a slow app is. The outbound gives the connection
// up a second later (policy uplinkOnly), and the app still gets the reply to its end. What the app sends in the
// meantime goes nowhere, as after any connection's end.
func TestASlowAppGetsAReplyTheOutboundIsDoneWith(t *testing.T) {
	s := newSlowCore(t)
	handler, ask := s.tun(t)
	if handler.replyIdle != 300*time.Second {
		t.Errorf("an app that stopped reading is given up after %v; want the idle limit of the policy", handler.replyIdle)
	}
	before := runtime.NumGoroutine()
	quiet, sends := ask(40001), ask(40002)
	s.letGo(t, 2)
	if _, err := sends.Write([]byte("more")); err != nil {
		t.Error(err)
	}
	s.open(t, 2)
	for name, conn := range map[string]*gonet.TCPConn{"quiet": quiet, "sends": sends} {
		if err := readAll(t, conn, slowReply-slowRead); err != nil {
			t.Errorf("%s: the reply ended with %v", name, err)
		}
		conn.Close()
	}
	s.open(t, 0)
	noMoreGoroutines(t, before)
}

// What ends an open connection ends one whose reply waits for a slow app, at once and with a reset.
func TestACutEndsTheReplyThatASlowAppStillReads(t *testing.T) {
	fromPort := func(tag string, port uint32, outbound string) *router.RoutingRule {
		return &router.RoutingRule{RuleTag: tag, TargetTag: &router.RoutingRule_Tag{Tag: outbound},
			SourcePortList: &net.PortList{Range: []*net.PortRange{{From: port, To: port}}}}
	}
	s := newSlowCore(t, fromPort("elarni-per-app-listed-0", 40001, "direct"), fromPort("server", 40002, "other"))
	first, ask := s.tun(t)
	second, askSecond := s.tun(t)
	before := runtime.NumGoroutine()
	moved, switched, stopped, last := ask(40001), ask(40002), ask(40003), askSecond(40004)
	s.letGo(t, 4)
	s.open(t, 4)
	for i, cut := range []struct {
		name string
		conn *gonet.TCPConn
		do   func()
	}{
		{"a rule change", moved, func() {
			rules := s.instance.GetFeature(routing.RouterType()).(*router.Router)
			common.Must(rules.ReloadRules(&router.Config{Rule: []*router.RoutingRule{fromPort("elarni-per-app-listed-0", 40001, "block")}}, false))
			s.CloseMovedPerAppConnections()
		}},
		{"a server change", switched, func() { s.ClosePolicyOwnerConnections(routing.FlowOwnerFilter{SelectedTag: "other"}) }},
		{"the end of the TUN", stopped, func() { first.Close() }},
		{"the end of the core", last, func() { s.DefaultDispatcher.Close() }},
	} {
		cut.do()
		s.open(t, 3-i)
		if err := readAll(t, cut.conn, slowReply-slowRead); !isAppReset(err) {
			t.Errorf("%s: the reply ended with %v; want a reset", cut.name, err)
		}
		cut.conn.Close()
	}
	second.Close()
	noMoreGoroutines(t, before)
}

// heldWriter is a TCPWriter whose app reads nothing more until readOn, with the last bytes of a reply in its queue.
type heldWriter struct {
	*TCPWriter
	app          *recordingWriter
	readOn       func()
	resets, fins atomic.Int32
}

func newHeldWriter() *heldWriter {
	reads, entered := make(chan struct{}), make(chan struct{}, 1)
	w := &heldWriter{app: &recordingWriter{}, readOn: sync.OnceFunc(func() { close(reads) })}
	w.TCPWriter = &TCPWriter{Writer: w.app, Async: true,
		CloseWrite: func() error { w.fins.Add(1); return nil },
		Reset:      func() { w.resets.Add(1); w.readOn() },
	}
	common.Must(w.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, tcpAsyncThreshold))))
	w.app.mu.Lock()
	w.app.block, w.app.entered = reads, entered
	w.app.mu.Unlock()
	common.Must(w.WriteMultiBuffer(buf.MergeBytes(nil, []byte("end"))))
	<-entered
	return w
}

// check checks how the reply ended.
func (w *heldWriter) check(t *testing.T, whole bool) {
	t.Helper()
	w.finish()
	wantResets, wantFINs := int32(1), int32(0)
	if whole {
		wantResets, wantFINs = 0, 1
	}
	if w.resets.Load() != wantResets || w.fins.Load() != wantFINs {
		t.Errorf("%d resets and %d ends, want %d and %d", w.resets.Load(), w.fins.Load(), wantResets, wantFINs)
	}
	if got := w.app.written.Len(); whole && got != tcpAsyncThreshold+len("end") {
		t.Errorf("the app got %d bytes, want %d", got, tcpAsyncThreshold+len("end"))
	}
}

// Only a reply that came whole outlives its outbound. One that was cut is reset, also when Close follows or never
// comes, and does not end as if it were complete.
func TestTCPWriterKeepsOnlyAWholeReplyForASlowApp(t *testing.T) {
	for _, test := range []struct {
		name  string
		end   func(*TCPWriter)
		whole bool // Close came first
		kept  bool
	}{
		{"Cancel", (*TCPWriter).Cancel, false, false},
		{"Fail", (*TCPWriter).Fail, false, false},
		{"Interrupt", (*TCPWriter).Interrupt, false, false},
		{"Cancel after Close", (*TCPWriter).Cancel, true, true},
		{"Fail after Close", (*TCPWriter).Fail, true, true},
		{"Interrupt after Close", (*TCPWriter).Interrupt, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := newHeldWriter()
			closed := make(chan struct{})
			if test.whole {
				go func() { _ = w.Close(); close(closed) }()
				for begun := false; !begun; time.Sleep(time.Millisecond) {
					w.mu.Lock()
					begun = w.whole
					w.mu.Unlock()
				}
			}
			test.end(w.TCPWriter)
			if got := w.resets.Load(); test.kept != (got == 0) {
				t.Errorf("%d resets", got)
			}
			w.readOn()
			if test.whole {
				<-closed
			} else if w.fins.Load() != 0 {
				t.Error("the app got the end of a reply that was cut")
			} else {
				_ = w.Close()
			}
			w.check(t, test.kept)
		})
	}
}

// The time that is left for the app's side can be over as soon as it starts (policy uplinkOnly 0), and the outbound
// then gives the connection up before the reply is closed.
func TestAWholeReplyOutlivesAnOutboundThatEndsAtOnce(t *testing.T) {
	for name, end := range map[string]func(buf.Writer){
		"Cancel": func(w buf.Writer) { w.(interface{ Cancel() }).Cancel() },
		"Fail":   pipe.Fail,
	} {
		t.Run(name, func(t *testing.T) {
			held := newHeldWriter()
			w := &dispatcher.SizeStatWriter{Counter: &testCounter{}, Writer: held.TCPWriter}
			if err := pipe.CloseReply(w, func() { end(w); held.readOn() }); err != nil {
				t.Error(err)
			}
			held.check(t, true)
		})
	}
}
