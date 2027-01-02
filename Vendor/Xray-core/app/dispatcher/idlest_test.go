package dispatcher

import (
	"context"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
)

// iOS ends the extension with all its connections when its memory runs out, so the connections that waited longest
// go first. A wrong choice cuts a download, the health check or a name lookup.
func TestCloseIdlestEndsWhatWaitedLongest(t *testing.T) {
	errors.LogInfo(context.Background(), "the logger starts here: within the bubble it would stop the clock")
	synctest.Test(t, func(t *testing.T) {
		f := newOpenFixture(t, fromInbound("app", "elarni-socks", "elarni-direct"), fromInbound("check", "elarni-check", "elarni-direct"))
		opens := 0
		onOpen := func(context.Context) { opens++ }
		OnOpen.Store(&onOpen)
		defer OnOpen.Store(nil)
		type held struct {
			ctx      context.Context
			timer    *signal.ActivityTimer
			returned chan struct{}
		}
		open := func(inbound string, target net.Destination) *held {
			ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: inbound, Source: net.TCPDestination(net.LocalHostIP, 1000)})
			reader, app := pipe.New(pipe.WithoutSizeLimit())
			replies, writer := pipe.New(pipe.WithoutSizeLimit())
			h := &held{returned: make(chan struct{})}
			go func() {
				defer close(h.returned)
				_ = f.d.DispatchLink(ctx, target, &buf.Link{Reader: reader, Writer: writer})
			}()
			h.ctx = (<-f.opened).ctx
			t.Cleanup(func() {
				common.Interrupt(app)
				common.Interrupt(replies)
				<-h.returned
			})
			return h
		}
		withTimer := func(h *held) *held {
			h.timer = signal.CancelAfterInactivity(h.ctx, func() {}, time.Hour)
			t.Cleanup(func() { h.timer.SetTimeout(0) })
			return h
		}
		unknown := open("elarni-socks", openTarget)
		dns := withTimer(open("elarni-socks", net.TCPDestination(net.ParseAddress("192.0.2.1"), 53)))
		dot := withTimer(open("elarni-socks", net.TCPDestination(net.ParseAddress("192.0.2.1"), 853)))
		check := withTimer(open("elarni-check", openTarget))
		busy := withTimer(open("elarni-socks", openTarget))
		oldest := withTimer(open("elarni-socks", openTarget))
		time.Sleep(5 * time.Minute)
		older := withTimer(open("elarni-socks", openTarget))
		time.Sleep(2 * time.Minute)
		busy.timer.Update() // opened first, and has traffic
		time.Sleep(30 * time.Second)
		if opens != 7 {
			t.Errorf("told of %d connections, want 7", opens)
		}

		expect := func(when string, n int, idleFor time.Duration, want ...*held) {
			t.Helper()
			before := map[*held]bool{}
			all := map[string]*held{"unknown": unknown, "dns": dns, "dot": dot, "check": check, "busy": busy, "oldest": oldest, "older": older}
			for _, h := range all {
				before[h] = h.ctx.Err() == nil
			}
			ended, wait := f.d.CloseIdlest(n, idleFor, "elarni-socks", "elarni-tun")
			wait()
			if ended != len(want) {
				t.Errorf("%s: %d ended, want %d", when, ended, len(want))
			}
			for name, h := range all {
				wanted := false
				for _, w := range want {
					wanted = wanted || w == h
				}
				if gone := before[h] && h.ctx.Err() != nil; gone != wanted {
					t.Errorf("%s: %s ended: %v, want %v", when, name, gone, wanted)
				}
			}
		}
		expect("none is that old", 10, 10*time.Minute)
		expect("one of the idle", 1, time.Minute, oldest)
		expect("all idle for a minute", 10, time.Minute, older)
		expect("nothing idle is left", 10, time.Minute)
		expect("any", 10, 0, busy)
	})
}

// blockingEnd is the app's side of a connection whose end takes as long as the test wants.
type blockingEnd struct {
	buf.Writer
	once             sync.Once
	ending, released chan struct{}
}

func (w *blockingEnd) Interrupt() {
	w.once.Do(func() { close(w.ending) })
	<-w.released
	common.Interrupt(w.Writer)
}

// openApp opens a connection of an app and returns the context that its outbound got, and its writer.
func openApp(t *testing.T, f *openFixture) (context.Context, *blockingEnd) {
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "elarni-socks", Source: net.TCPDestination(net.LocalHostIP, 1000)})
	reader, app := pipe.New(pipe.WithoutSizeLimit())
	replies, writer := pipe.New(pipe.WithoutSizeLimit())
	end := &blockingEnd{Writer: writer, ending: make(chan struct{}), released: make(chan struct{})}
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		_ = f.d.DispatchLink(ctx, openTarget, &buf.Link{Reader: reader, Writer: end})
	}()
	opened := (<-f.opened).ctx
	t.Cleanup(func() {
		common.Interrupt(app)
		common.Interrupt(replies)
		<-returned
	})
	return opened, end
}

func watchOpens(t *testing.T) {
	onOpen := func(context.Context) {}
	OnOpen.Store(&onOpen)
	t.Cleanup(func() { OnOpen.Store(nil) })
}

// A connection may go on while CloseIdlest waits for the lock.
func TestCloseIdlestLeavesWhatHadTrafficMeanwhile(t *testing.T) {
	watchOpens(t)
	f := newOpenFixture(t, fromInbound("app", "elarni-socks", "elarni-direct"))
	ctx, end := openApp(t, f)
	close(end.released)
	timer := signal.CancelAfterInactivity(ctx, func() {}, time.Hour)
	defer timer.SetTimeout(0)
	time.Sleep(20 * time.Millisecond)
	f.d.rerouting.Lock()
	result := make(chan int)
	go func() {
		ended, _ := f.d.CloseIdlest(1, 10*time.Millisecond, "elarni-socks")
		result <- ended
	}()
	time.Sleep(200 * time.Millisecond) // it has chosen and waits
	timer.Update()
	f.d.rerouting.Unlock()
	if ended := <-result; ended != 0 || ctx.Err() != nil {
		t.Error("a connection that had traffic again was ended")
	}
}

// The end of a connection may take long, and the dispatcher must go on meanwhile.
func TestCloseIdlestEndsConnectionsWithoutTheLock(t *testing.T) {
	watchOpens(t)
	f := newOpenFixture(t, fromInbound("app", "elarni-socks", "elarni-direct"))
	ctx, end := openApp(t, f)
	timer := signal.CancelAfterInactivity(ctx, func() {}, time.Hour)
	defer timer.SetTimeout(0)
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.d.CloseIdlest(1, 0, "elarni-socks")
	}()
	<-end.ending
	if f.d.rerouting.TryLock() {
		f.d.rerouting.Unlock()
	} else {
		t.Error("the dispatcher is locked while a connection ends")
	}
	close(end.released)
	<-done
}

// Only an iPhone asks for the activity, and says so with OnOpen.
func TestActivityIsKeptOnlyWhenAskedFor(t *testing.T) {
	f := newOpenFixture(t, fromInbound("app", "elarni-socks", "elarni-direct"))
	ctx, end := openApp(t, f)
	close(end.released)
	timer := signal.CancelAfterInactivity(ctx, func() {}, time.Hour)
	defer timer.SetTimeout(0)
	for _, connection := range f.d.open.list() {
		if _, known := connection.activity.Last(); known {
			t.Error("the activity of a connection is kept though nothing asks for it")
		}
	}
}

// A stopping core with hundreds of connections took an iPhone's extension past its limit when they ended together, and
// the apps connect again meanwhile.
func TestEndAllEndsInPartsAndRefusesNewConnections(t *testing.T) {
	watchOpens(t)
	f := newOpenFixture(t, fromInbound("app", "elarni-socks", "elarni-direct"))
	var opened []context.Context
	for range 5 {
		ctx, end := openApp(t, f)
		close(end.released)
		opened = append(opened, ctx)
	}
	again := func() error {
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "elarni-socks", Source: net.TCPDestination(net.LocalHostIP, 1000)})
		reader, app := pipe.New(pipe.WithoutSizeLimit())
		replies, writer := pipe.New(pipe.WithoutSizeLimit())
		defer common.Interrupt(app)
		defer common.Interrupt(replies)
		return f.d.DispatchLink(ctx, openTarget, &buf.Link{Reader: reader, Writer: writer})
	}
	var parts [][2]int // left, and still on the list
	part := func(left int) int {
		parts = append(parts, [2]int{left, f.tracked()})
		if err := again(); err == nil {
			t.Error("an app connected to the core that is stopping")
		}
		return 2
	}
	EndPart.Store(&part)
	defer EndPart.Store(nil)
	f.d.EndAll()
	if want := [][2]int{{5, 5}, {3, 3}, {1, 1}}; !slices.Equal(parts, want) {
		t.Errorf("connections left and still held before each part: %v, want %v", parts, want)
	}
	for _, ctx := range opened {
		if ctx.Err() == nil {
			t.Error("a connection was not ended")
		}
	}
	if len(f.opened) != 0 {
		t.Error("an outbound got a connection of the core that is stopping")
	}
}

func TestEndAllDoesNotWaitLongForAStuckOutbound(t *testing.T) {
	f := newOpenFixture(t, fromInbound("app", "elarni-socks", "elarni-direct"))
	release := make(chan struct{})
	f.handlers.handlers["elarni-direct"] = &stuckHandler{tag: "elarni-direct", opened: f.opened, release: release}
	var dispatches sync.WaitGroup
	defer dispatches.Wait()
	defer close(release)
	for range 30 {
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "elarni-socks", Source: net.TCPDestination(net.LocalHostIP, 1000)})
		reader, _ := pipe.New(pipe.WithoutSizeLimit())
		_, writer := pipe.New(pipe.WithoutSizeLimit())
		dispatches.Go(func() { _ = f.d.DispatchLink(ctx, openTarget, &buf.Link{Reader: reader, Writer: writer}) })
		<-f.opened
	}
	one := func(int) int { return 1 }
	EndPart.Store(&one)
	defer EndPart.Store(nil)
	start := time.Now()
	f.d.EndAll()
	if took := time.Since(start); took > 2500*time.Millisecond {
		t.Errorf("the stop waited %v for an outbound that is stuck", took)
	}
}
