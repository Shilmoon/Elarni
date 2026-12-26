package inbound_test

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/internal/coretest"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// dispatcherRecorder takes the connections in place of an inbound's proxy.
type dispatcherRecorder struct {
	proxy.Inbound
	got chan routing.Dispatcher
}

func (r dispatcherRecorder) Process(_ context.Context, _ net.Network, _ stat.Connection, dispatcher routing.Dispatcher) error {
	r.got <- dispatcher
	return nil
}

// The UDP association of a proxy inbound asks the dispatcher it was handed for the tunnel's moves, FakeDNS names and
// QUIC peers (app/routing/udp_moves.go). Behind a wrapper that only dispatches it heard of none, and every new
// destination of an open socket stayed on the server the tunnel had left.
func TestAnInboundGetsTheCoresOwnDispatcher(t *testing.T) {
	port := net.Port(coretest.FreePort(t))
	stream := &internet.StreamConfig{ProtocolName: "raw"}
	instance, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&proxyman.InboundConfig{}), serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&router.Config{}), serial.ToTypedMessage(&dispatcher.Config{}),
		},
		Inbound: []*core.InboundHandlerConfig{{
			Tag: "in",
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				Listen: net.NewIPOrDomain(net.LocalHostIP), PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(port)}}, StreamSettings: stream,
			}),
			ProxySettings: serial.ToTypedMessage(&socks.ServerConfig{UdpEnabled: true}),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	handler, err := instance.Inbound.GetHandler(t.Context(), "in")
	if err != nil {
		t.Fatal(err)
	}
	recorder := dispatcherRecorder{Inbound: handler.Proxy, got: make(chan routing.Dispatcher, 1)}
	handler.Proxy = recorder
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", net.TCPDestination(net.LocalHostIP, port).NetAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case got := <-recorder.got:
		if got != instance.Dispatcher {
			t.Errorf("the inbound dispatches with %T; want the core's dispatcher", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the inbound took no connection")
	}
}
