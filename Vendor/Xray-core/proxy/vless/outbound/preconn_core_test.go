package outbound_test

import (
	"context"
	gonet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	proxymanoutbound "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet"
)

func TestVLESSPreConnWithRealProxymanSendThroughAndDialerProxyShutdown(t *testing.T) {
	t.Cleanup(outbound.SetPreConnWaits(15*time.Millisecond, 50*time.Millisecond, 10*time.Millisecond))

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
	vlessCfg := &outbound.Config{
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
	ohm := instance.Outbound

	// Static sendThrough dialer works with preConnWorker without panicking.
	stHandler := ohm.GetHandler("vless-sendthrough").(*proxymanoutbound.Handler)
	vlessST := stHandler.Proxy.(*outbound.Handler)
	if !vlessST.EnsurePreConns(dest) {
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
	go dpHandler.Dispatch(dispatchCtx, &buf.Link{Reader: r, Writer: w})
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
