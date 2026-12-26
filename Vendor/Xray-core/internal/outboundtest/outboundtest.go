// Package outboundtest makes the outbound handler that a proxy under test dials with (Elarni). A proxy's own tests cannot
// import the core, which imports every proxy.
package outboundtest

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/dns/localdns"
	"github.com/xtls/xray-core/app/policy"
	appproxyman "github.com/xtls/xray-core/app/proxyman"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/raw"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/proto"
)

func init() {
	if len(internet.Transports) == 0 { // the core, where a test links it, brings the whole table
		internet.Transports = map[string]internet.Transport{
			"raw": {NewConfig: func() interface{} { return new(raw.Config) }, NewDialer: internet.DialerFromFunc(raw.Dial), Listen: raw.ListenTCP},
		}
	}
}

// Dial opens a connection in place of the outbound's transport.
type Dial func(ctx context.Context, dest net.Destination) (net.Conn, error)

// Outbound is what New makes.
type Outbound struct {
	Settings *appproxyman.SenderConfig // nil: raw TCP and plain UDP, no gateway
	Dial     Dial                      // opens every connection of the outbound, TCP and UDP; nil: the transport does
	Instance func(*runtime.Instance)   // what the proxy finds in the core besides bare policies, statistics and local DNS
}

// New makes an outbound whose proxy build returns, in an instance of its own that ends with the test. The proxy gets
// the same context as in a core: proxyman.FromContext and runtime.MustFromContext work on it.
func New(t testing.TB, outbound Outbound, build func(context.Context) (proxy.Outbound, error)) *proxyman.Handler {
	t.Helper()
	instance := runtime.NewInstance(context.Background())
	t.Cleanup(func() { _ = instance.Close() })
	instance.Policy, instance.Stats, instance.DNS = new(policy.Instance), new(stats.Instance), localdns.New()
	if outbound.Instance != nil {
		outbound.Instance(instance)
	}
	config := &configpb.OutboundHandlerConfig{Tag: "proxy"}
	if outbound.Settings != nil {
		config.SenderSettings = serial.ToTypedMessage(outbound.Settings)
	}
	created, err := proxyman.NewHandler(instance.Ctx, config, instance.Policy, instance.Stats,
		func(ctx context.Context, _ *serial.TypedMessage) (proxy.Outbound, proto.Message, error) {
			made, err := build(ctx)
			return made, nil, err
		})
	if err != nil {
		t.Fatal(err)
	}
	handler := created.(*proxyman.Handler)
	if outbound.Dial != nil {
		handler.Transport = transport(outbound.Dial)
		mask := internet.NewFinalMask(nil, []internet.UDPMask{datagrams(outbound.Dial)}, handler.StreamSettings.SocketSettings)
		mask.OwnerCtx = handler.StreamSettings.FinalMask.OwnerCtx
		handler.StreamSettings.FinalMask = mask
	}
	return handler
}

type transport Dial

func (d transport) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	return d(ctx, dest)
}

// datagrams is the mask that has the test's dial open the outbound's UDP sockets.
type datagrams Dial

func (d datagrams) HandleDial() {}

func (d datagrams) WrapPacketConnClient(ctx context.Context, _ net.PacketConn, dest *net.Destination, _ *internet.MaskDialer) (net.PacketConn, error) {
	conn, err := d(ctx, *dest)
	if err != nil {
		return nil, err
	}
	packets, _ := internet.PacketConnFromConn(conn)
	return packets, nil
}

func (d datagrams) WrapPacketConnServer(context.Context, net.PacketConn) (net.PacketConn, error) {
	return nil, errors.New("an outbound has no server")
}
