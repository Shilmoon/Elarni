package outbound

import (
	"context"
	goerrors "errors"
	gonet "net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	proxymanoutbound "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	"github.com/xtls/xray-core/transport/pipe"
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
	hFail := &Handler{baseCtx: context.Background(), testpre: 1000}
	dest := net.TCPDestination(net.LocalHostIP, 443)
	if _, _, ok := hFail.ensurePreConns(context.Background(), failDialer, dest); !ok {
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
	hOk := &Handler{baseCtx: context.Background(), testpre: 4}
	if _, _, ok := hOk.ensurePreConns(context.Background(), okDialer, dest); !ok {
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

func TestVLESSPreConnWithRealProxymanSendThroughAndDialerProxyShutdown(t *testing.T) {
	origMin, origMax, origWait := preConnRetryMin, preConnRetryMax, preConnSuccessWait
	preConnRetryMin = 15 * time.Millisecond
	preConnRetryMax = 50 * time.Millisecond
	preConnSuccessWait = 10 * time.Millisecond
	t.Cleanup(func() {
		preConnRetryMin = origMin
		preConnRetryMax = origMax
		preConnSuccessWait = origWait
	})

	// Accept loop on loopback so real TCP dials succeed.
	ln, err := gonet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case accepted <- struct{}{}:
			default:
			}
			_ = c.Close()
		}
	}()
	dest := net.TCPDestination(net.LocalHostIP, net.Port(ln.Addr().(*gonet.TCPAddr).Port))

	// 1. Real proxyman/outbound.Handler with static sendThrough="127.0.0.1":
	// preConnWorker must NOT panic on empty session.Outbounds and must dial cleanly.
	vlessCfg := &Config{
		Vnext: &protocol.ServerEndpoint{
			Address: net.NewIPOrDomain(net.LocalHostIP),
			Port:    uint32(dest.Port),
			User: &protocol.User{
				Account: serial.ToTypedMessage(&vless.Account{
					Id:      "00000000-0000-0000-0000-000000000001",
					Testpre: 2,
				}),
			},
		},
	}
	instance, err := core.New(&core.Config{
		App: []*serial.TypedMessage{serial.ToTypedMessage(&proxyman.OutboundConfig{})},
		Outbound: []*core.OutboundHandlerConfig{
			{
				Tag:           "direct-proxy",
				ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
			},
			{
				Tag: "vless-sendthrough",
				SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
					Via: net.NewIPOrDomain(net.LocalHostIP),
				}),
				ProxySettings: serial.ToTypedMessage(vlessCfg),
			},
			{
				Tag: "vless-origin",
				SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
					Via: net.NewIPOrDomain(net.DomainAddress("origin")),
				}),
				ProxySettings: serial.ToTypedMessage(vlessCfg),
			},
			{
				Tag: "vless-dialerproxy",
				SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
					StreamSettings: &internet.StreamConfig{
						SocketSettings: &internet.SocketConfig{
							DialerProxy: "direct-proxy",
						},
					},
				}),
				ProxySettings: serial.ToTypedMessage(vlessCfg),
			},
		},
	})
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	ohm := instance.GetFeature(outbound.ManagerType()).(outbound.Manager)

	// Static sendThrough dialer works with preConnWorker without panicking.
	stHandler := ohm.GetHandler("vless-sendthrough").(*proxymanoutbound.Handler)
	vlessST := &Handler{
		baseCtx: context.WithValue(context.Background(), core.XrayKey(1), instance),
		testpre: 2,
	}
	if _, _, ok := vlessST.ensurePreConns(context.Background(), stHandler, dest); !ok {
		t.Fatal("ensurePreConns failed for static sendThrough")
	}
	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for pre-conn dial through static sendThrough")
	}
	if err := vlessST.Close(); err != nil {
		t.Fatalf("vlessST.Close: %v", err)
	}

	// Per-flow sendThrough="origin" reports HasPerFlowGateway() == true so pooling is skipped.
	originHandler := ohm.GetHandler("vless-origin").(*proxymanoutbound.Handler)
	if !originHandler.HasPerFlowGateway() {
		t.Fatal("expected sendThrough=origin handler to report HasPerFlowGateway() == true")
	}
	if stHandler.HasPerFlowGateway() {
		t.Fatal("expected static sendThrough=127.0.0.1 handler to report HasPerFlowGateway() == false")
	}

	// 2. dialerProxy shutdown deadlock regression:
	// Dispatch one flow through the real dialerProxy handler inside outbound.Manager so its
	// testpre workers start resolving dialerProxy via Manager.GetHandler(), then call
	// instance.Close() (which calls outbound.Manager.Close()). Must complete without deadlocking!
	dpHandler := ohm.GetHandler("vless-dialerproxy").(*proxymanoutbound.Handler)
	r, w := pipe.New()
	_ = w.Close()
	dispatchCtx, dispatchCancel := context.WithCancel(context.Background())
	dispatchCtx = session.ContextWithOutbounds(dispatchCtx, []*session.Outbound{{Target: dest}})
	go dpHandler.Dispatch(dispatchCtx, &transport.Link{Reader: r, Writer: w})
	time.Sleep(50 * time.Millisecond)
	dispatchCancel()

	closed := make(chan error, 1)
	go func() {
		closed <- instance.Close()
	}()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("instance.Close returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("deadlock: outbound.Manager.Close blocked waiting on VLESS dialerProxy preConn workers")
	}
}
