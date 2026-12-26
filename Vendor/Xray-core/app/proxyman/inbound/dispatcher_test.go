package inbound

import (
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/transport/internet"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
)

// The UDP association of a proxy inbound asks the dispatcher it was handed for the tunnel's moves, FakeDNS names and
// QUIC peers (transport/internet/udp/moves.go). Behind a wrapper that only dispatches it heard of none, and every new
// destination of an open socket stayed on the server the tunnel had left.
func TestAnInboundGetsTheCoresOwnDispatcher(t *testing.T) {
	stream := &internet.StreamConfig{ProtocolName: "tcp"}
	instance, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&proxyman.InboundConfig{}), serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&router.Config{}), serial.ToTypedMessage(&dispatcher.Config{}),
		},
		Inbound: []*core.InboundHandlerConfig{{
			Tag: "in",
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				Listen: net.NewIPOrDomain(net.LocalHostIP), PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(1080)}}, StreamSettings: stream,
			}),
			ProxySettings: serial.ToTypedMessage(&socks.ServerConfig{UdpEnabled: true}),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	handler, err := instance.GetFeature(inbound.ManagerType()).(inbound.Manager).GetHandler(t.Context(), "in")
	if err != nil {
		t.Fatal(err)
	}
	workers := handler.(*AlwaysOnInboundHandler).workers
	if len(workers) == 0 {
		t.Fatal("the inbound has no worker")
	}
	for _, w := range workers {
		var got routing.Dispatcher
		switch w := w.(type) {
		case *tcpWorker:
			got = w.dispatcher
		case *udpWorker:
			got = w.dispatcher
		}
		if got != instance.GetFeature(routing.DispatcherType()) {
			t.Errorf("%T dispatches with %T; want the core's dispatcher", w, got)
		}
	}
}
