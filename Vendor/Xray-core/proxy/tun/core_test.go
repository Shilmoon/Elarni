package tun

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	dnsapp "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/dns/fakedns"
	"github.com/xtls/xray-core/app/dns/localdns"
	applog "github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/policy"
	appproxyman "github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/loopback"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/raw"
	"google.golang.org/protobuf/proto"
)

// The core, where a test links it, replaces this with its whole table.
func init() {
	internet.Transports["raw"] = internet.Transport{NewConfig: func() any { return new(raw.Config) }, NewDialer: internet.DialerFromFunc(raw.Dial), Listen: raw.ListenTCP}
}

// startCore starts a core with these apps and outbounds, which ends with the test. Package core imports this one, so
// the tests in here put its parts together themselves, in the order of core.New: the DNS, the router, the dispatcher
// and the outbounds are the real ones.
func startCore(t *testing.T, config *configpb.Config) *runtime.Instance {
	t.Helper()
	s := runtime.NewInstance(context.Background())
	t.Cleanup(func() { s.Close() })
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var err error
	var dnsConfig *dnsapp.Config
	var routerConfig *router.Config
	s.Policy, s.Stats = new(policy.Instance), new(stats.Instance)
	for _, app := range config.App {
		settings, err := app.GetInstance()
		must(err)
		switch settings := settings.(type) {
		case *applog.Config:
			s.Logger, err = applog.New(s.Ctx, settings)
			must(err)
			s.AddComponents(s.Logger)
		case *policy.Config:
			s.Policy, err = policy.New(s.Ctx, settings)
		case *stats.Config:
			s.Stats, err = stats.NewManager(s.Ctx, settings)
		case *fakedns.FakeDnsPoolMulti:
			holder, err := fakedns.NewFakeDNSHolderMulti(settings)
			must(err)
			s.FakeDNS = holder
			s.AddComponents(holder)
		case *dnsapp.Config:
			dnsConfig = settings
		case *router.Config:
			routerConfig = settings
		case *dispatcher.Config, *appproxyman.InboundConfig, *appproxyman.OutboundConfig:
		default:
			t.Fatalf("no app for a %T", settings)
		}
		must(err)
	}
	s.AddComponents(s.Policy, s.Stats)
	s.Inbound, err = inbound.New(s.Ctx, nil)
	must(err)
	s.Outbound, err = outbound.New(s.Ctx, nil)
	must(err)
	dispatch := new(dispatcher.DefaultDispatcher)
	s.Dispatcher = dispatch
	if dnsConfig != nil {
		client, err := dnsapp.New(s.Ctx, dnsConfig, dispatch, s.FakeDNS)
		must(err)
		s.DNS = client
		s.AddComponents(client)
	} else {
		s.DNS = localdns.New()
	}
	s.Router = new(router.Router)
	s.AddComponents(s.Router)
	must(s.Router.Init(s.Ctx, routerConfig, s.DNS, s.Outbound, nil))
	dispatch.Init(s.Outbound, s.Router, s.Policy, s.Stats, s.FakeDNS)
	s.AddComponents(dispatch, s.Outbound, s.Inbound)
	for _, settings := range config.Outbound {
		addOutbound(t, s, settings)
	}
	must(s.Start())
	return s
}

// addOutbound gives the core one more outbound, as core.AddOutboundHandler does.
func addOutbound(t *testing.T, s *runtime.Instance, config *configpb.OutboundHandlerConfig) {
	t.Helper()
	handler, err := outbound.NewHandler(s.Ctx, config, s.Policy, s.Stats, newOutboundProxy)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Outbound.AddHandler(s.Ctx, handler); err != nil {
		t.Fatal(err)
	}
}

func newOutboundProxy(ctx context.Context, message *serial.TypedMessage) (made proxy.Outbound, config proto.Message, err error) {
	config, err = message.GetInstance()
	if err != nil {
		return nil, nil, err
	}
	switch config := config.(type) {
	case *freedom.Config:
		made, err = freedom.New(ctx, config)
	case *loopback.Config:
		made, err = loopback.New(ctx, config)
	case *shadowsocks.ClientConfig:
		made, err = shadowsocks.NewClient(ctx, config)
	case *vlessoutbound.Config:
		made, err = vlessoutbound.New(ctx, config)
	default:
		err = errors.New("no outbound for a ", message.Type)
	}
	return made, config, err
}

// newTUN makes the core's TUN handler, without a tag, and does not start it.
func newTUN(t *testing.T, s *runtime.Instance) *Handler {
	t.Helper()
	handler, err := New(inbound.ContextWithHandler(s.Ctx, &inbound.AlwaysOnInboundHandler{Ctx: s.Ctx}), &Config{Name: "test", MTU: 1500})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}
