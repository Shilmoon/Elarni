package inbound_test

import (
	"context"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/proto"
)

// heldProxy keeps each connection it is given until the test lets go of all, whatever happens to them.
type heldProxy struct {
	processing chan context.Context
	release    chan struct{}
}

func (heldProxy) Network() []net.Network { return []net.Network{net.Network_TCP} }

func (p heldProxy) Process(ctx context.Context, _ net.Network, _ stat.Connection, _ routing.Dispatcher) error {
	p.processing <- ctx
	<-p.release
	return nil
}

// tcpPipe is one end of a pipe that says it is TCP, as every connection of a listener does.
type tcpPipe struct{ stdnet.Conn }

func (tcpPipe) LocalAddr() stdnet.Addr {
	return &stdnet.TCPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 1080}
}
func (tcpPipe) RemoteAddr() stdnet.Addr {
	return &stdnet.TCPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 2000}
}

type openListener struct{}

func (openListener) Close() error   { return nil }
func (openListener) Addr() net.Addr { return &net.TCPAddr{} }

// An inbound that closes ends the connections it accepted, and one that its listener hands over late is closed and
// never processed.
func TestWorkerConnectionsCloseAcceptedAndRejectLateCallbacks(t *testing.T) {
	const transport = "elarni-test-listener"
	var accept func(stat.Connection)
	internet.Transports[transport] = internet.Transport{
		NewConfig: func() any { return new(struct{}) },
		Listen: func(ctx context.Context, _ net.Address, _ net.Port, _ *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
			accept = func(conn stat.Connection) { handler(ctx, conn) }
			return openListener{}, nil
		},
	}
	t.Cleanup(func() { delete(internet.Transports, transport) })
	held := heldProxy{processing: make(chan context.Context, 2), release: make(chan struct{})}
	defer close(held.release)
	handler, err := inbound.NewHandler(t.Context(), &configpb.InboundHandlerConfig{
		Tag: "in",
		ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
			Listen: net.NewIPOrDomain(net.LocalHostIP), PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(1080)}},
			StreamSettings: &internet.StreamConfig{ProtocolName: transport},
		}),
	}, new(policy.Instance), new(stats.Instance), nil, func(context.Context, *serial.TypedMessage) (proxy.Inbound, proto.Message, error) {
		return held, nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := handler.Start(); err != nil {
		t.Fatal(err)
	}
	accepted, peer := stdnet.Pipe()
	accept(tcpPipe{accepted})
	var ctx context.Context
	select {
	case ctx = <-held.processing:
	case <-time.After(5 * time.Second):
		t.Fatal("running worker rejected a connection")
	}
	if err := handler.Close(); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() == nil {
		t.Fatal("processing context survived Close")
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("accepted connection left open: %v", err)
	}
	late, latePeer := stdnet.Pipe()
	accept(tcpPipe{late})
	_ = latePeer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := latePeer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("callback racing Close was left open: %v", err)
	}
	select {
	case <-held.processing:
		t.Fatal("callback racing Close was accepted")
	default:
	}
	// A closed inbound stays closed: a reload makes a new one.
	if err := handler.Start(); err == nil {
		t.Fatal("a closed inbound started again")
	}
}
