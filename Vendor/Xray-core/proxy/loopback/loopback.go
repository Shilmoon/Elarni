package loopback

import (
	"context"

	proxyman "github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
)

type Loopback struct {
	inboundTag         string
	sniffingRequest    session.SniffingRequest
	dispatcherInstance routing.Dispatcher
}

// CarriesLargePackets implements proxy.LargePacketCarrier.
func (l *Loopback) CarriesLargePackets() {}

// InboundTag is the inbound whose routing the traffic sent here takes next (Elarni: the DNS
// outbound's IPv6 check follows a route through it to the outbound it ends at).
func (l *Loopback) InboundTag() string { return l.inboundTag }

const maxLoopbackHops = 8

type loopbackHopsKey struct{}

func loopbackHopsFromContext(ctx context.Context) int {
	if hops, ok := ctx.Value(loopbackHopsKey{}).(int); ok {
		return hops
	}
	return 0
}

func (l *Loopback) Process(ctx context.Context, link *transport.Link, _ internet.Dialer) error {
	hops := loopbackHopsFromContext(ctx)
	if hops >= maxLoopbackHops {
		return errors.New("loopback hop limit exceeded (", maxLoopbackHops, ")")
	}
	ctx = context.WithValue(ctx, loopbackHopsKey{}, hops+1)

	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("target not specified.")
	}
	ob.Name = "loopback"
	destination := ob.Target

	errors.LogInfo(ctx, "opening connection to ", destination)
	content := new(session.Content)
	// Re-entered traffic may resolve for IP rules unless its origin may not,
	// such as a query from the DNS module itself.
	if origin := session.ContentFromContext(ctx); origin != nil {
		content.SkipDNSResolve = origin.SkipDNSResolve
		// Without its own sniffing the second pass would lose what the first
		// sniffed, and protocol and attribute rules would stop matching.
		content.Protocol = origin.Protocol
		content.Attributes = origin.Attributes
		// The second pass sniffs nothing more, so a silent client would wait again for its first payload.
		content.ClientSilent = origin.ClientSilent
	}
	content.SniffingRequest = l.sniffingRequest

	ctx = session.ContextWithContent(ctx, content)
	inbound := &session.Inbound{}
	originInbound := session.InboundFromContext(ctx)
	if originInbound != nil {
		// get a shallow copy to avoid modifying the inbound tag in upstream context
		*inbound = *originInbound
	}
	// Elarni: the DNS outbound's IPv6 check routes an asker's own traffic from where it came in.
	if inbound.OriginTag == "" {
		inbound.OriginTag = inbound.Tag
	}
	inbound.Tag = l.inboundTag
	ctx = session.ContextWithInbound(ctx, inbound)

	err := l.dispatcherInstance.DispatchLink(ctx, destination, link)
	if err != nil {
		return errors.New(ctx, "failed to process loopback connection").Base(err)
	}
	return nil
}

func (l *Loopback) init(config *Config, dispatcherInstance routing.Dispatcher) error {
	l.dispatcherInstance = dispatcherInstance
	l.inboundTag = config.InboundTag
	if config.Sniffing.GetEnabled() {
		request, err := proxyman.BuildSniffingRequest(config.Sniffing)
		if err != nil {
			return errors.New("failed to build loopback sniffing request").Base(err)
		}
		l.sniffingRequest = request
	}
	return nil
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		l := new(Loopback)
		err := core.RequireFeatures(ctx, func(dispatcherInstance routing.Dispatcher) error {
			return l.init(config.(*Config), dispatcherInstance)
		})
		return l, err
	}))
}
