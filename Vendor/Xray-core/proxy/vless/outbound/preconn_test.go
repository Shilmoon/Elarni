package outbound

import (
	"context"
	goerrors "errors"
	gonet "net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/reverse"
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

func (d *spyPreDialer) Dial(ctx context.Context, _ net.Destination) (net.Conn, error) {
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

// preConnHandler is a handler that makes connections in advance by parent, as New builds it but for the cap of testpre.
func preConnHandler(parent *proxyman.Handler, testpre uint32) *Handler {
	h := &Handler{parent: parent, testpre: testpre}
	h.ctx, h.stop = context.WithCancel(parent.Ctx)
	return h
}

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
	dest := net.TCPDestination(net.LocalHostIP, 443)
	hFail := preConnHandler(newOutbound(t, dest, &vless.Account{}, failDialer.Dial), 1000)
	if _, ok := hFail.ensurePreConns(dest); !ok {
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
	hOk := preConnHandler(newOutbound(t, dest, &vless.Account{}, okDialer.Dial), 4)
	if _, ok := hOk.ensurePreConns(dest); !ok {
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
	for _, closed := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			var started atomic.Bool
			h := preConnHandler(newOutbound(t, net.TCPDestination(net.LocalHostIP, 443), &vless.Account{}, nil), 0)
			h.closeReverse = reverse.StartIntranet(context.Background(), nil, func(context.Context) (context.Context, *buf.Link, error) {
				started.Store(true)
				return nil, nil, goerrors.New("no server")
			})
			if closed {
				if err := h.Close(); err != nil {
					t.Fatalf("Close error: %v", err)
				}
			}
			time.Sleep(5 * time.Second)
			if started.Load() == closed {
				t.Errorf("closed %v: the reverse started: %v", closed, started.Load())
			}
			_ = h.Close()
		})
	}
}
