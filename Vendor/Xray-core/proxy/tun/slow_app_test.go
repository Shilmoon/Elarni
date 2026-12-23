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
	"github.com/xtls/xray-core/proxy/blackhole"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// windowLink is a device with a queue that holds a large window, as Wintun's: replies go to the app through the
// queue of TCPWriter.
type windowLink struct{ *link }

func (windowLink) Window() int32 { return 1 << 20 }

// dialAsOnWindows is dialThroughTun over such a device, for apps whose system takes 64 KiB that they have not read.
func dialAsOnWindows(t *testing.T, handler *Handler) func(port uint16) *gonet.TCPConn {
	t.Helper()
	fixed := tcpip.TCPModerateReceiveBufferOption(false)
	dial := connectThroughDevice(t, handler, func(l *link) Tun { return windowLink{l} },
		&tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: 64 << 10, Max: 64 << 10}, &fixed)
	return func(port uint16) *gonet.TCPConn {
		t.Helper()
		conn, _, err := dial(port)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conn.SetDeadline(time.Now().Add(30 * time.Second))
		return conn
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
}

func (d writesReply) DispatchLink(_ context.Context, _ net.Destination, link *transport.Link) error {
	d.ready(link.Writer.(*TCPWriter))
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
		conn := dialAsOnWindows(t, &Handler{dispatcher: writesReply{ready: func(w *TCPWriter) {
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
		conn := dialAsOnWindows(t, &Handler{replyIdle: idle, dispatcher: writesReply{ready: func(*TCPWriter) {}}})(40000)
		if _, err := io.ReadFull(conn, make([]byte, slowRead)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * idle)
		if err := readAll(t, conn, slowReply-slowRead); !isAppReset(err) {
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
			{Tag: "block", ProxySettings: serial.ToTypedMessage(&blackhole.Config{})}},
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
		conn := dial(port)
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
		{"a server change", switched, func() { s.CloseConnectionsThrough("other") }},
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

// Only a reply that Close declared whole outlives its outbound. One that was cut is reset, also when Close follows or
// never comes, and does not end as if it were complete.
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
			reads, entered := make(chan struct{}), make(chan struct{}, 1)
			readOn := sync.OnceFunc(func() { close(reads) })
			app := &recordingWriter{}
			var resets, fins atomic.Int32
			w := &TCPWriter{Writer: app, Async: true,
				CloseWrite: func() error { fins.Add(1); return nil },
				Reset:      func() { resets.Add(1); readOn() },
			}
			common.Must(w.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, tcpAsyncThreshold))))
			app.mu.Lock()
			app.block, app.entered = reads, entered
			app.mu.Unlock()
			common.Must(w.WriteMultiBuffer(buf.MergeBytes(nil, []byte("end"))))
			<-entered

			closed := make(chan struct{})
			if test.whole {
				go func() { _ = w.Close(); close(closed) }()
				for begun := false; !begun; time.Sleep(time.Millisecond) {
					w.mu.Lock()
					begun = w.whole
					w.mu.Unlock()
				}
			}
			test.end(w)
			if got := resets.Load(); test.kept != (got == 0) {
				t.Errorf("%d resets", got)
			}
			readOn()
			if test.whole {
				<-closed
			} else if fins.Load() != 0 {
				t.Error("the app got the end of a reply that was cut")
			} else {
				_ = w.Close()
			}
			w.finish()
			wantResets, wantFINs := int32(1), int32(0)
			if test.kept {
				wantResets, wantFINs = 0, 1
			}
			if resets.Load() != wantResets || fins.Load() != wantFINs {
				t.Errorf("%d resets and %d ends, want %d and %d", resets.Load(), fins.Load(), wantResets, wantFINs)
			}
			if got := app.written.Len(); test.kept && got != tcpAsyncThreshold+len("end") {
				t.Errorf("the app got %d bytes, want %d", got, tcpAsyncThreshold+len("end"))
			}
		})
	}
}
