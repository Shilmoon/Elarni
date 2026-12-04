package outbound

import (
	"context"
	goerrors "errors"
	gonet "net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type spyPreDialer struct {
	mu          sync.Mutex
	active      atomic.Int32
	peak        atomic.Int32
	attempts    atomic.Int32
	fail        bool
	closedCount atomic.Int32
}

type trackedConn struct {
	gonet.Conn
	onClose func()
	once    sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(c.onClose)
	return c.Conn.Close()
}

func (d *spyPreDialer) Dial(ctx context.Context, _ net.Destination) (stat.Connection, error) {
	cur := d.active.Add(1)
	for {
		p := d.peak.Load()
		if cur <= p || d.peak.CompareAndSwap(p, cur) {
			break
		}
	}
	defer d.active.Add(-1)
	d.attempts.Add(1)
	if d.fail {
		return nil, goerrors.New("simulated dial failure")
	}
	a, b := gonet.Pipe()
	tc := &trackedConn{
		Conn: a,
		onClose: func() {
			d.closedCount.Add(1)
			_ = b.Close()
		},
	}
	return tc, nil
}

func (d *spyPreDialer) DestIpAddress() net.IP                                 { return nil }
func (d *spyPreDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

var _ internet.Dialer = (*spyPreDialer)(nil)

func TestVLESSPreConnCapsConcurrencyBacksOffAndCleansUpOnClose(t *testing.T) {
	origMin, origMax, origWait := preConnRetryMin, preConnRetryMax, preConnSuccessWait
	preConnRetryMin = 20 * time.Millisecond
	preConnRetryMax = 80 * time.Millisecond
	preConnSuccessWait = 10 * time.Millisecond
	t.Cleanup(func() {
		preConnRetryMin = origMin
		preConnRetryMax = origMax
		preConnSuccessWait = origWait
	})

	// 1. Failing dialer: worker count capped at maxVLESSPreConns (even with testpre=1000),
	// backs off instead of tight-looping, and stops cleanly on Close().
	failDialer := &spyPreDialer{fail: true}
	hFail := &Handler{testpre: 1000}
	dest := net.TCPDestination(net.LocalHostIP, 443)
	if _, _, ok := hFail.ensurePreConns(failDialer, dest); !ok {
		t.Fatal("ensurePreConns returned false")
	}
	time.Sleep(60 * time.Millisecond)
	if err := hFail.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}
	if peak := failDialer.peak.Load(); peak > int32(maxVLESSPreConns) {
		t.Fatalf("peak concurrent dials = %d, want <= %d", peak, maxVLESSPreConns)
	}
	attemptsAfterClose := failDialer.attempts.Load()
	time.Sleep(40 * time.Millisecond)
	if got := failDialer.attempts.Load(); got != attemptsAfterClose {
		t.Fatalf("pre-connect workers kept dialing after Close: %d -> %d", attemptsAfterClose, got)
	}

	// 2. Succeeding dialer: unconsumed pre-connected sockets are closed when Handler.Close() runs.
	okDialer := &spyPreDialer{fail: false}
	hOk := &Handler{testpre: 4}
	if _, _, ok := hOk.ensurePreConns(okDialer, dest); !ok {
		t.Fatal("ensurePreConns returned false")
	}
	// Wait briefly for workers to open conns and block trying to send on unbuffered preConns.
	deadline := time.Now().Add(time.Second)
	for okDialer.attempts.Load() < 4 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if err := hOk.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}
	if got, want := okDialer.closedCount.Load(), okDialer.attempts.Load(); got != want {
		t.Fatalf("abandoned pre-conns closed = %d, opened = %d", got, want)
	}
}

func TestVLESSReverseCloseCancelsDelayedStart(t *testing.T) {
	origDelay := reverseStartDelay
	reverseStartDelay = 50 * time.Millisecond
	t.Cleanup(func() { reverseStartDelay = origDelay })

	var started atomic.Bool
	h := &Handler{
		reverse: &Reverse{
			monitorTask: &task.Periodic{
				Execute: func() error {
					started.Store(true)
					return nil
				},
				Interval: time.Hour,
			},
		},
	}
	rvsStartCtx, rvsStartCancel := context.WithCancel(context.Background())
	h.reverseCancel = rvsStartCancel
	done := make(chan struct{})
	go func() {
		defer close(done)
		timer := time.NewTimer(reverseStartDelay)
		defer timer.Stop()
		select {
		case <-rvsStartCtx.Done():
			return
		case <-timer.C:
		}
		h.reverseMu.Lock()
		if !h.reverseClosed {
			_ = h.reverse.Start()
		}
		h.reverseMu.Unlock()
	}()

	if err := h.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reverse start goroutine did not exit after Close")
	}
	time.Sleep(80 * time.Millisecond)
	if started.Load() {
		t.Fatal("reverse monitor started after Handler.Close")
	}
}
