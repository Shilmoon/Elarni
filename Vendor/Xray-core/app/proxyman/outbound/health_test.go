package outbound

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// watchedPipe is a connection the account watches, and the server's end of it.
func watchedPipe(t *testing.T, health *Health) (*stat.CounterConnection, net.Conn) {
	t.Helper()
	near, far := net.Pipe()
	t.Cleanup(func() {
		_ = near.Close()
		_ = far.Close()
	})
	return health.watch(context.Background(), near, nil, nil, false, nil).(*stat.CounterConnection), far
}

// ended reports whether the other end of a pipe was closed.
func ended(far net.Conn) bool {
	_ = far.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, err := far.Read(make([]byte, 1))
	return err != nil && !errors.Is(err, os.ErrDeadlineExceeded)
}

// A proxy writes its header and the first of an app's bytes through a buffered writer, whose
// flush goes past the connection's traffic count. A request that fits that flush whole, as a TLS
// hello and most HTTP requests do, is a question to the server all the same.
func TestHealthCountsARequestSentThroughABufferedWriter(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	near, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer near.Close()
	far, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer far.Close()
	health := &Health{}
	connection := health.watch(context.Background(), near, nil, nil, false, nil)
	writer := buf.NewBufferedWriter(buf.NewWriter(connection))
	if _, err := writer.Write([]byte("header and request")); err != nil {
		t.Fatal(err)
	}
	if view := health.View(time.Time{}); !view.Asked.IsZero() {
		t.Fatalf("bytes that were not sent yet are a wait: %+v", view)
	}
	if err := writer.SetBuffered(false); err != nil {
		t.Fatal(err)
	}
	if view := health.View(time.Time{}); view.Asked.IsZero() {
		t.Fatalf("the request that was flushed is no wait: %+v", view)
	}
	if _, err := far.Write([]byte("answer")); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Read(make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	if view := health.View(time.Time{}); !view.Asked.IsZero() {
		t.Fatalf("an answered connection still waits: %+v", view)
	}
	// Once it buffers no more, the writer passes plain writes on the same way.
	if _, err := writer.Write([]byte("next request")); err != nil {
		t.Fatal(err)
	}
	if view := health.View(time.Time{}); view.Asked.IsZero() {
		t.Fatalf("the next request is no wait: %+v", view)
	}
}

// ownCarrier is a proxy that opens its own connections to its server, as TUIC, WireGuard and
// ShadowQUIC do: the account sees none of its bytes.
type ownCarrier struct{}

func (ownCarrier) Process(context.Context, *transport.Link, internet.Dialer) error { return nil }

// A connection given to the server is use of the server, whatever its proxy dials with; a probe's
// is not.
func TestHealthCountsAConnectionGivenToTheServerAsUse(t *testing.T) {
	handler := &Handler{proxy: ownCarrier{}}
	health := handler.Health()
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: xnet.TCPDestination(xnet.DomainAddress("site.test"), 80)}})
	handler.Dispatch(ContextWithProbe(ctx), &transport.Link{})
	if view := health.View(time.Time{}); !view.Used.IsZero() {
		t.Fatalf("a probe counts as use: %+v", view)
	}
	handler.Dispatch(ctx, &transport.Link{})
	if view := health.View(time.Time{}); view.Used.IsZero() {
		t.Fatalf("a connection given to the server is no use of it: %+v", view)
	}
}

// A wait that was given up is read with how long it lasted, whatever the server's bytes on other
// connections clear meanwhile: a wait with no length would count for nothing.
func TestHealthReadsAGivenUpWaitWithItsLength(t *testing.T) {
	health := &Health{}
	answered, _ := watchedPipe(t, health)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				answered.ReadCounter.Add(1)
			}
		}
	}()
	for range 20000 {
		health.mu.Lock()
		health.left(healthNow() - int64(time.Second))
		health.mu.Unlock()
		if view := health.View(time.Time{}); !view.Left.IsZero() && view.LeftFor < time.Second {
			close(stop)
			<-done
			t.Fatalf("a wait that was given up after a second is read as %v long", view.LeftFor)
		}
	}
	close(stop)
	<-done
}

// A dial in flight is a question the server owes an answer to; one that ended is not, and a dial
// its own connection gave up says nothing about the server but how long it was waited for.
func TestHealthCountsDialsThatSayWhatTheServerDid(t *testing.T) {
	health := &Health{}
	hanging := health.dialBegan(context.Background(), false, func() {})
	if view := health.View(time.Time{}); view.Asked.IsZero() || view.DialFailures != 0 {
		t.Fatalf("with a dial in flight: %+v", view)
	}
	// The caller saw the server answer after that dial began: it is no evidence any more.
	if view := health.View(time.Now()); !view.Asked.IsZero() {
		t.Fatalf("a dial from before the cutoff still counts: %+v", view)
	}
	time.Sleep(20 * time.Millisecond)
	health.dialEnded(hanging, false, false)
	view := health.View(time.Time{})
	if !view.Asked.IsZero() || view.DialFailures != 0 {
		t.Fatalf("after its connection gave the dial up: %+v", view)
	}
	if view.Left.IsZero() || view.LeftFor < 20*time.Millisecond || view.LeftFor > 10*time.Second {
		t.Fatalf("the wait that was given up: %+v", view)
	}
	health.dialEnded(health.dialBegan(context.Background(), false, func() {}), true, false)
	health.dialEnded(health.dialBegan(context.Background(), false, func() {}), true, false)
	view = health.View(time.Time{})
	if view.DialFailures != 2 || view.FailedAt.IsZero() || !view.Asked.IsZero() {
		t.Fatalf("after two failed dials: %+v", view)
	}
	health.dialEnded(health.dialBegan(context.Background(), false, func() {}), true, true)
	if view := health.View(time.Time{}); view.DialFailures != 0 || !view.FailedAt.IsZero() {
		t.Fatalf("after a dial that connected: %+v", view)
	}
}

// Bytes sent start a connection's wait at the first of them; bytes received end it. Counts of
// zero, which a read that failed reports, change nothing.
func TestHealthWaitsFromTheFirstBytesSentToTheNextReceived(t *testing.T) {
	health := &Health{}
	connection, _ := watchedPipe(t, health)
	sent, received := connection.WriteCounter, connection.ReadCounter
	sent.Add(0)
	if view := health.View(time.Time{}); !view.Asked.IsZero() {
		t.Fatalf("nothing was sent: %+v", view)
	}
	sent.Add(10)
	first := health.View(time.Time{}).Asked
	if first.IsZero() {
		t.Fatal("bytes were sent and the server owes nothing")
	}
	time.Sleep(2 * time.Millisecond)
	sent.Add(10)
	if again := health.View(time.Time{}).Asked; !again.Equal(first) {
		t.Fatalf("the wait began at %v, then at %v", first, again)
	}
	received.Add(0)
	if view := health.View(time.Time{}); view.Asked.IsZero() || !view.Heard.IsZero() {
		t.Fatalf("nothing was received: %+v", view)
	}
	received.Add(1)
	if view := health.View(time.Time{}); !view.Asked.IsZero() || view.Heard.IsZero() || view.Used.IsZero() {
		t.Fatalf("after bytes were received: %+v", view)
	}
}

// The selector's own probes prove the server alive, and that is all they say: a probe that hangs
// or is given up is the selector's to judge, not evidence from an app, and its bytes are no use
// of the server.
func TestHealthLeavesProbesOutOfTheEvidence(t *testing.T) {
	health := &Health{}
	dial := health.dialBegan(context.Background(), true, nil)
	if view := health.View(time.Time{}); !view.Asked.IsZero() {
		t.Fatalf("with a probe's dial in flight: %+v", view)
	}
	time.Sleep(5 * time.Millisecond)
	health.dialEnded(dial, false, false)
	if view := health.View(time.Time{}); !view.Left.IsZero() {
		t.Fatalf("after a probe's dial was given up: %+v", view)
	}
	near, far := net.Pipe()
	defer far.Close()
	probe := health.watch(context.Background(), near, nil, nil, true, nil).(*stat.CounterConnection)
	probe.WriteCounter.Add(10)
	if view := health.View(time.Time{}); !view.Asked.IsZero() {
		t.Fatalf("with a probe that waits: %+v", view)
	}
	_ = probe.Close()
	if view := health.View(time.Time{}); !view.Left.IsZero() {
		t.Fatalf("after a probe that waited was closed: %+v", view)
	}
	probe.ReadCounter.Add(10)
	if view := health.View(time.Time{}); view.Heard.IsZero() || !view.Used.IsZero() {
		t.Fatalf("after a probe was answered: %+v", view)
	}
	// A dial of a probe that fails or connects says what the server did, like any other.
	health.dialEnded(health.dialBegan(context.Background(), true, nil), true, false)
	if view := health.View(time.Time{}); view.DialFailures != 1 {
		t.Fatalf("after a probe's dial failed: %+v", view)
	}
}

// Each connection waits on its own: what the server sends on one says nothing about a request
// another still waits for, as when a path lets a connection's first packets through and then
// drops the rest.
func TestHealthKeepsAConnectionsWaitWhileAnotherIsAnswered(t *testing.T) {
	health := &Health{}
	frozen, _ := watchedPipe(t, health)
	other, _ := watchedPipe(t, health)
	frozen.WriteCounter.Add(10)
	asked := health.View(time.Time{}).Asked
	time.Sleep(2 * time.Millisecond)
	other.WriteCounter.Add(10)
	other.ReadCounter.Add(10)
	view := health.View(time.Time{})
	if !view.Asked.Equal(asked) || view.Heard.IsZero() {
		t.Fatalf("after another connection was answered: %+v, asked at %v", view, asked)
	}
	// What the caller has seen the server answer since is left out, here too.
	if view := health.View(time.Now()); !view.Asked.IsZero() {
		t.Fatalf("a wait from before the cutoff still counts: %+v", view)
	}
	frozen.ReadCounter.Add(1)
	if view := health.View(time.Time{}); !view.Asked.IsZero() {
		t.Fatalf("after the waiting connection was answered: %+v", view)
	}
}

// A connection closed while it waited leaves its wait behind, until the server is heard again:
// an app that gave up on a request is the only trace a short-lived connection leaves.
func TestHealthRemembersAWaitThatWasGivenUp(t *testing.T) {
	health := &Health{}
	connection, _ := watchedPipe(t, health)
	connection.WriteCounter.Add(10)
	asked := health.View(time.Time{}).Asked
	time.Sleep(20 * time.Millisecond)
	_ = connection.Close()
	_ = connection.Close()
	view := health.View(time.Time{})
	if !view.Asked.IsZero() || !view.Left.Equal(asked) || view.LeftFor < 20*time.Millisecond {
		t.Fatalf("after the waiting connection was closed: %+v, asked at %v", view, asked)
	}
	if view := health.View(time.Now()); !view.Left.IsZero() {
		t.Fatalf("a wait given up before the cutoff still counts: %+v", view)
	}
	// A connection that owed nothing when it closed leaves nothing.
	quiet, _ := watchedPipe(t, health)
	quiet.WriteCounter.Add(10)
	quiet.ReadCounter.Add(10)
	if view := health.View(time.Time{}); !view.Left.IsZero() {
		t.Fatalf("after the server was heard: %+v", view)
	}
	_ = quiet.Close()
	if view := health.View(time.Time{}); !view.Left.IsZero() || !view.Asked.IsZero() {
		t.Fatalf("after a connection that owed nothing was closed: %+v", view)
	}
}

// The connections that wait since before a moment can be closed, and with them, when asked, the
// ones the server sent nothing on since; a connection that still gets bytes stays.
func TestHealthClosesTheConnectionsThatStalled(t *testing.T) {
	health := &Health{}
	waiting, waitingFar := watchedPipe(t, health)
	idle, idleFar := watchedPipe(t, health)
	live, liveFar := watchedPipe(t, health)
	waiting.WriteCounter.Add(10)
	time.Sleep(5 * time.Millisecond)
	since := time.Now()
	time.Sleep(5 * time.Millisecond)
	live.WriteCounter.Add(10)
	live.ReadCounter.Add(10)
	if closed := health.CloseStalled(since, false); closed != 1 {
		t.Fatalf("closed %d connections that waited", closed)
	}
	if !ended(waitingFar) || ended(idleFar) || ended(liveFar) {
		t.Fatal("not only the waiting connection was closed")
	}
	if view := health.View(time.Time{}); !view.Asked.IsZero() {
		t.Fatalf("after the waiting connection was closed: %+v", view)
	}
	if closed := health.CloseStalled(since, false); closed != 0 {
		t.Fatalf("closed %d connections again", closed)
	}
	if closed := health.CloseStalled(since, true); closed != 1 {
		t.Fatalf("closed %d connections the server sent nothing on", closed)
	}
	if !ended(idleFar) || ended(liveFar) {
		t.Fatal("not only the silent connection was closed")
	}
	_ = idle
}

func TestHealthMonotonicCloseStalledOlderThanAndViewCutoff(t *testing.T) {
	health := &Health{}
	stalled, stalledFar := watchedPipe(t, health)
	fresh, freshFar := watchedPipe(t, health)

	stalled.WriteCounter.Add(10)
	time.Sleep(25 * time.Millisecond)
	fresh.WriteCounter.Add(10)

	// CloseStalledOlderThan computes monotonic cutoff without stripping the monotonic clock.
	if closed := health.CloseStalledOlderThan(time.Now(), 15*time.Millisecond, false); closed != 1 {
		t.Fatalf("CloseStalledOlderThan closed %d connections, want 1", closed)
	}
	if !ended(stalledFar) || ended(freshFar) {
		t.Fatal("expected only the older stalled connection to be closed")
	}

	// Wall-only cutoff stripped via Round(0) still works consistently with View().
	wallOnlyFuture := time.Now().Add(time.Second).Round(0)
	if view := health.View(wallOnlyFuture); !view.Asked.IsZero() {
		t.Fatalf("expected future wall-only cutoff to filter out wait, got %+v", view)
	}
}

func TestHealthFastReplyBeforeWriteCompletionDoesNotMarkConnectionWaiting(t *testing.T) {
	health := &Health{}
	conn, far := watchedPipe(t, health)

	type writeSpan interface {
		BeginWrite() uint64
		AddAfter(seq uint64, bytes int64) int64
		UncountedAfter(seq uint64, bytes int64)
	}
	span, ok := conn.WriteCounter.(writeSpan)
	if !ok {
		t.Fatal("watched WriteCounter does not implement writeSpan")
	}

	// Simulate a fast loopback reply read before the writer goroutine records its write completion.
	seq := span.BeginWrite()
	conn.ReadCounter.Add(16)
	span.AddAfter(seq, 16)
	if view := health.View(time.Time{}); !view.Asked.IsZero() {
		t.Fatalf("AddAfter following a read left connection waiting: %+v", view)
	}

	seq = span.BeginWrite()
	conn.ReadCounter.Add(8)
	span.UncountedAfter(seq, 8)
	if view := health.View(time.Time{}); !view.Asked.IsZero() {
		t.Fatalf("UncountedAfter following a read left connection waiting: %+v", view)
	}

	time.Sleep(25 * time.Millisecond)
	if closed := health.CloseStalledOlderThan(time.Now(), 10*time.Millisecond, false); closed != 0 {
		t.Fatalf("CloseStalledOlderThan closed %d idle connections", closed)
	}
	if ended(far) {
		t.Fatal("idle connection was closed after fast reply")
	}

	// Without an intervening read, BeginWrite + AddAfter marks the connection waiting normally.
	seq = span.BeginWrite()
	span.AddAfter(seq, 12)
	if view := health.View(time.Time{}); view.Asked.IsZero() {
		t.Fatal("AddAfter without intervening read did not mark connection waiting")
	}
}

// answeringConn is a connection whose server answers while a write to it is still under way, as a
// server on loopback does before the writing goroutine counts what it wrote.
type answeringConn struct {
	net.Conn
	answer func()
}

func (c answeringConn) Write(b []byte) (int, error) {
	c.answer()
	return len(b), nil
}

// An answer that comes while the write that asked for it is under way answers it: whichever way
// the bytes leave, the connection waits for nothing after, and an idle connection is not ended as
// stalled for it. A write that nothing answered still waits from when it began.
func TestHealthTakesAnAnswerThatCameWhileTheWriteWasUnderWay(t *testing.T) {
	writes := map[string]func(net.Conn) error{
		"connection": func(connection net.Conn) error {
			_, err := connection.Write([]byte("request"))
			return err
		},
		"one buffer": func(connection net.Conn) error {
			return buf.NewWriter(connection).WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("request"))})
		},
		"several buffers": func(connection net.Conn) error {
			return buf.NewWriter(connection).WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("head")), buf.FromBytes([]byte("body"))})
		},
		"buffered flush": func(connection net.Conn) error {
			writer := buf.NewBufferedWriter(buf.NewWriter(connection))
			if _, err := writer.Write([]byte("header and request")); err != nil {
				return err
			}
			return writer.SetBuffered(false)
		},
	}
	for name, write := range writes {
		t.Run(name, func(t *testing.T) {
			health := &Health{}
			near, far := net.Pipe()
			t.Cleanup(func() {
				_ = near.Close()
				_ = far.Close()
			})
			var connection *stat.CounterConnection
			answered := true
			conn := answeringConn{Conn: near, answer: func() {
				if answered {
					connection.ReadCounter.Add(int64(len("answer")))
				}
			}}
			connection = health.watch(context.Background(), conn, nil, nil, false, nil).(*stat.CounterConnection)
			if err := write(connection); err != nil {
				t.Fatal(err)
			}
			if view := health.View(time.Time{}); !view.Asked.IsZero() {
				t.Fatalf("the server answered during the write and still owes: %+v", view)
			}
			if closed := health.CloseStalledOlderThan(time.Now().Add(time.Hour), 0, false); closed != 0 {
				t.Fatalf("%d answered connections were ended as stalled", closed)
			}

			answered = false
			began := time.Now()
			if err := write(connection); err != nil {
				t.Fatal(err)
			}
			done := time.Now()
			if asked := health.View(time.Time{}).Asked; asked.Before(began) || asked.After(done) {
				t.Fatalf("an unanswered write from %v to %v waits since %v", began, done, asked)
			}
		})
	}
}

// heldConn's writes wait to be let go, so that two are under way at once.
type heldConn struct {
	net.Conn
	entered, release chan struct{}
}

func (c heldConn) Write(b []byte) (int, error) {
	c.entered <- struct{}{}
	<-c.release
	return len(b), nil
}

// Each write waits from when it began: an answer that came after two writes to one connection began
// answers both, whichever ends first.
func TestHealthTakesAnAnswerToWritesThatOverlapped(t *testing.T) {
	health := &Health{}
	near, far := net.Pipe()
	t.Cleanup(func() {
		_ = near.Close()
		_ = far.Close()
	})
	conn := heldConn{Conn: near, entered: make(chan struct{}), release: make(chan struct{})}
	connection := health.watch(context.Background(), conn, nil, nil, false, nil).(*stat.CounterConnection)
	var writes sync.WaitGroup
	for range 2 {
		writes.Go(func() { _, _ = connection.Write([]byte("request")) })
	}
	<-conn.entered
	<-conn.entered
	connection.ReadCounter.Add(int64(len("answer")))
	conn.release <- struct{}{}
	conn.release <- struct{}{}
	writes.Wait()
	if view := health.View(time.Time{}); !view.Asked.IsZero() {
		t.Fatalf("the server answered both writes and still owes: %+v", view)
	}
}

// Health isolates waits, given-up waits, usage, dial failures, probes, and stalled connection
// closures per logical owner even when two owners share the same outbound handler.
func TestHealthIsolatesOwnersAndProbes(t *testing.T) {
	health := &Health{}
	recOwner := RecoveryHealthOwner("elarni-failover")
	g1Owner := PolicyGroupHealthOwner("elarni-policy-g1")
	g2Owner := PolicyGroupHealthOwner("elarni-policy-g2")
	perAppOwner := routing.FlowOwnerKey{Role: routing.FlowOwnerPerApp}

	watchAs := func(owner routing.FlowOwnerKey, probe bool) (*stat.CounterConnection, net.Conn) {
		near, far := net.Pipe()
		t.Cleanup(func() { _ = near.Close(); _ = far.Close() })
		ctx := routing.ContextWithFlowOwner(context.Background(), owner)
		if probe {
			ctx = ContextWithProbe(ctx)
		}
		return health.watch(ctx, near, nil, nil, probe, nil).(*stat.CounterConnection), far
	}

	g1Conn, g1Far := watchAs(g1Owner, false)
	g2Conn, g2Far := watchAs(g2Owner, false)
	recConn, recFar := watchAs(recOwner, false)
	perAppConn, perAppFar := watchAs(perAppOwner, false)

	// G1 stalls; G2, Recovery, and Per-App must see zero Asked/Left/Used from G1.
	g1Conn.WriteCounter.Add(16)
	time.Sleep(15 * time.Millisecond)
	if v := health.ViewOwner(g1Owner, time.Time{}); v.Asked.IsZero() {
		t.Fatalf("G1 ViewOwner missed stall: %+v", v)
	}
	for name, owner := range map[string]routing.FlowOwnerKey{"G2": g2Owner, "Recovery": recOwner, "PerApp": perAppOwner} {
		if v := health.ViewOwner(owner, time.Time{}); !v.Asked.IsZero() || !v.Left.IsZero() || !v.Used.IsZero() {
			t.Fatalf("%s ViewOwner leaked G1 observation: %+v", name, v)
		}
	}

	// Owner-scoped CloseStalled for G1 closes ONLY G1.
	if closed := health.CloseStalledOlderThanForOwner(g1Owner, time.Now(), 5*time.Millisecond, true); closed != 1 {
		t.Fatalf("CloseStalledOlderThanForOwner(G1) = %d, want 1", closed)
	}
	if !ended(g1Far) || ended(g2Far) || ended(recFar) || ended(perAppFar) {
		t.Fatal("G1 owner-scoped close affected another owner's connection")
	}

	// A dial in flight ends with its own owner's cleanup, not another's.
	dialing := func(owner routing.FlowOwnerKey) context.Context {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		health.dialBegan(routing.ContextWithFlowOwner(context.Background(), owner), false, cancel)
		return ctx
	}
	g1Dial, perAppDial := dialing(g1Owner), dialing(perAppOwner)
	time.Sleep(15 * time.Millisecond)
	if closed := health.CloseStalledOlderThanForOwner(g1Owner, time.Now(), 5*time.Millisecond, false); closed != 1 {
		t.Fatalf("the cleanup of G1 ended %d dials, want 1", closed)
	}
	if g1Dial.Err() == nil || perAppDial.Err() != nil {
		t.Fatalf("after the cleanup of G1 its dial: %v, Per-App's: %v", g1Dial.Err(), perAppDial.Err())
	}

	// Recovery stalls and closes only Recovery, sparing Per-App, G2, and unowned (unknown) flows.
	unknownConn, unknownFar := watchAs(routing.FlowOwnerKey{}, false)
	recConn.WriteCounter.Add(16)
	perAppConn.WriteCounter.Add(16)
	g2Conn.WriteCounter.Add(16)
	unknownConn.WriteCounter.Add(16)
	time.Sleep(15 * time.Millisecond)
	if closed := health.CloseStalledOlderThanForOwner(recOwner, time.Now(), 5*time.Millisecond, false); closed != 1 {
		t.Fatalf("CloseStalledOlderThanForOwner(Recovery) = %d, want 1", closed)
	}
	if !ended(recFar) || ended(perAppFar) || ended(g2Far) || ended(unknownFar) {
		t.Fatal("Recovery owner-scoped close affected Per-App, G2, or FlowOwnerUnknown")
	}
	if recOwner.Matches(routing.FlowOwnerKey{}) || RecoveryHealthOwner("").Matches(routing.FlowOwnerKey{}) {
		t.Fatal("Recovery owner filter must never match FlowOwnerUnknown")
	}

	// Active probes (both failed dials and successful reads) MUST NOT mutate passive per-owner
	// observations (ViewOwner: DialFailures, FailedAt, Heard, Used, Left), while leaving legacy
	// handler-wide View behavior intact.
	fresh := &Health{}
	recProbeCtx := ContextWithProbe(routing.ContextWithFlowOwner(context.Background(), recOwner))
	fresh.dialEnded(fresh.dialBegan(recProbeCtx, true, nil), true, false)
	if v := fresh.ViewOwner(recOwner, time.Time{}); v.DialFailures != 0 || !v.FailedAt.IsZero() || !v.Heard.IsZero() || !v.Used.IsZero() || !v.Left.IsZero() {
		t.Fatalf("failed active probe mutated passive ViewOwner on fresh health: %+v", v)
	}
	if gv := fresh.View(time.Time{}); gv.DialFailures != 1 {
		t.Fatalf("legacy global View DialFailures = %d, want 1", gv.DialFailures)
	}

	// On health where Recovery already recorded a passive given-up wait (Left) from app traffic,
	// a successful Recovery probe read and dial must NOT update ViewOwner.Heard or clear Left.
	beforeProbe := health.ViewOwner(recOwner, time.Time{})
	if beforeProbe.Left.IsZero() || !beforeProbe.Heard.IsZero() {
		t.Fatalf("expected passive Left and zero Heard before probe, got %+v", beforeProbe)
	}
	probeConn, _ := watchAs(recOwner, true)
	probeConn.ReadCounter.Add(8)
	health.dialEnded(health.dialBegan(recProbeCtx, true, nil), true, true)
	health.dialEnded(health.dialBegan(recProbeCtx, true, nil), true, false)
	afterProbe := health.ViewOwner(recOwner, time.Time{})
	if !afterProbe.Heard.IsZero() || !afterProbe.Used.IsZero() || afterProbe.DialFailures != 0 || afterProbe.Left != beforeProbe.Left || afterProbe.LeftFor != beforeProbe.LeftFor {
		t.Fatalf("active probe mutated passive Recovery ViewOwner: before=%+v after=%+v", beforeProbe, afterProbe)
	}
	if v := health.ViewOwner(g2Owner, time.Time{}); !v.Heard.IsZero() || v.DialFailures != 0 {
		t.Fatalf("G2 ViewOwner leaked Recovery probe: %+v", v)
	}
}

// testTransport is a transport whose server is the dial's own: a testServer in the stream settings.
const testTransport = "elarni-test-dial"

func init() {
	common.Must(internet.RegisterTransportDialer(testTransport, func(ctx context.Context, _ xnet.Destination, settings *internet.MemoryStreamConfig) (stat.Connection, error) {
		return settings.ProtocolSettings.(*testServer).dial(ctx)
	}))
}

// testServer hands each dial to the test, which answers it: nil connects it. A dial gives up when
// its context ends, as a TLS handshake does, unless the server is deaf.
type testServer struct {
	dials chan *testDial
	deaf  bool
}

type testDial struct {
	ctx    context.Context
	answer chan error
	// The server's end of the connection a dial that connects gets.
	far net.Conn
}

func (s *testServer) dial(ctx context.Context) (stat.Connection, error) {
	near, far := net.Pipe()
	dial := &testDial{ctx: ctx, answer: make(chan error, 1), far: far}
	s.dials <- dial
	done := ctx.Done()
	if s.deaf {
		done = nil
	}
	var err error
	select {
	case err = <-dial.answer:
	case <-done:
		err = ctx.Err()
	}
	if err != nil {
		_ = near.Close()
		_ = far.Close()
		return nil, err
	}
	return near, nil
}

func testHandler(server *testServer) *Handler {
	return &Handler{streamSettings: &internet.MemoryStreamConfig{ProtocolName: testTransport, ProtocolSettings: server}}
}

var testDestination = xnet.TCPDestination(xnet.LocalHostIP, 443)

// A dial that has waited since before the cutoff, on a server the failover left, is ended, and a
// proxy's retry takes that end as final: another attempt on that server is futile. It is no
// evidence against the server. A younger dial and a probe's wait on.
func TestHealthEndsTheDialsThatStalled(t *testing.T) {
	server := &testServer{dials: make(chan *testDial)}
	handler := testHandler(server)
	health := handler.Health()
	attempts := 0
	ended := make(chan error, 1)
	go func() {
		ended <- retry.ExponentialBackoff(5, 0).OnContext(context.Background(), func() error {
			attempts++
			_, err := handler.Dial(context.Background(), testDestination)
			return err
		})
	}()
	<-server.dials
	time.Sleep(20 * time.Millisecond)
	waiting := make(chan error, 2)
	var young []*testDial
	for _, ctx := range []context.Context{context.Background(), ContextWithProbe(context.Background())} {
		go func() {
			_, err := handler.Dial(ctx, testDestination)
			waiting <- err
		}()
		young = append(young, <-server.dials)
	}
	closed := health.CloseStalledOlderThan(time.Now(), 10*time.Millisecond, false)
	select {
	case err := <-ended:
		if err == nil || attempts != 1 {
			t.Fatalf("the dial that stalled ended with %v after %d attempts", err, attempts)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the dial that stalled was not ended")
	}
	if closed != 1 {
		t.Fatalf("the cleanup ended %d dials", closed)
	}
	if view := health.View(time.Time{}); view.DialFailures != 0 || !view.Left.IsZero() || view.Asked.IsZero() {
		t.Fatalf("after the dial that stalled was ended: %+v", view)
	}
	select {
	case err := <-waiting:
		t.Fatalf("a younger dial or a probe's was ended: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	for _, dial := range young {
		dial.answer <- errors.New("refused")
		<-waiting
	}
}

// slowClose is a connection whose Close waits, as one that says goodbye on a dead path does.
type slowClose struct {
	net.Conn
	closing, release chan struct{}
}

func (c slowClose) Close() error {
	close(c.closing)
	<-c.release
	return c.Conn.Close()
}

// The dials that stalled end at once, not after the connections the same cleanup closes.
func TestHealthEndsTheDialsBeforeItClosesConnections(t *testing.T) {
	health := &Health{}
	near, far := net.Pipe()
	defer far.Close()
	slow := slowClose{Conn: near, closing: make(chan struct{}), release: make(chan struct{})}
	health.watch(context.Background(), slow, nil, nil, false, nil).(*stat.CounterConnection).WriteCounter.Add(10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	health.dialBegan(context.Background(), false, cancel)
	cleaned := make(chan int, 1)
	go func() { cleaned <- health.CloseStalledOlderThan(time.Now().Add(time.Hour), 0, false) }()
	<-slow.closing
	ended := ctx.Err() != nil
	close(slow.release)
	if closed := <-cleaned; closed != 2 || !ended {
		t.Fatalf("the cleanup ended %d; the dial before the connection was closed: %v", closed, ended)
	}
}

// A dial that connected is out of the cleanup's reach: its connection works on, and the context
// it dialed with, which a transport may keep using for the connection (a gRPC stream, WebSocket
// early data), lasts until the connection is closed, and no longer.
func TestHealthKeepsTheConnectionOfADialThatConnected(t *testing.T) {
	server := &testServer{dials: make(chan *testDial)}
	handler := testHandler(server)
	health := handler.Health()
	dialed := make(chan stat.Connection, 1)
	go func() {
		connection, err := handler.Dial(context.Background(), testDestination)
		if err != nil {
			t.Error(err)
		}
		dialed <- connection
	}()
	dial := <-server.dials
	dial.answer <- nil
	connection := <-dialed
	if connection == nil {
		t.FailNow()
	}
	if closed := health.CloseStalledOlderThan(time.Now().Add(time.Hour), 0, false); closed != 0 || dial.ctx.Err() != nil {
		t.Fatalf("the cleanup ended %d, and the context of the dial that connected: %v", closed, dial.ctx.Err())
	}
	go func() { _, _ = connection.Write([]byte("x")) }()
	if _, err := dial.far.Read(make([]byte, 1)); err != nil {
		t.Fatalf("the connection does not work: %v", err)
	}
	_ = connection.Close()
	if dial.ctx.Err() == nil {
		t.Fatal("the context of the dial outlives its connection")
	}
}

// A dial the cleanup ended while its transport connected all the same is ended too: its
// connection, which may depend on the context that was cancelled, is closed. Whichever of the two
// comes first, a connection that is handed on has its context.
func TestHealthEndsADialThatConnectedAfterTheCleanupEndedIt(t *testing.T) {
	server := &testServer{dials: make(chan *testDial), deaf: true}
	handler := testHandler(server)
	health := handler.Health()
	type result struct {
		connection stat.Connection
		err        error
	}
	results := make(chan result, 1)
	dial := func() *testDial {
		go func() {
			connection, err := handler.Dial(context.Background(), testDestination)
			results <- result{connection, err}
		}()
		return <-server.dials
	}
	given := dial()
	health.CloseStalledOlderThan(time.Now().Add(time.Hour), 0, false)
	select {
	case <-given.ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the dial was not ended")
	}
	given.answer <- nil
	if got := <-results; got.err == nil || !ended(given.far) {
		t.Fatalf("a dial that was ended connected: %v", got.err)
	}
	for range 200 {
		raced := dial()
		go func() { raced.answer <- nil }()
		health.CloseStalledOlderThan(time.Now().Add(time.Hour), 0, false)
		got := <-results
		switch {
		case got.err == nil && raced.ctx.Err() != nil:
			t.Fatal("a connection was handed on with its context cancelled")
		case got.err == nil:
			_ = got.connection.Close()
		case !ended(raced.far):
			t.Fatalf("a dial that was ended kept its connection: %v", got.err)
		}
	}
}
