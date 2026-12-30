package session

import (
	"context"
	"sync/atomic"

	"github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
)

const (
	inboundSessionKey         ctx.SessionKey = 1
	outboundSessionKey        ctx.SessionKey = 2
	contentSessionKey         ctx.SessionKey = 3
	isReverseMuxKey           ctx.SessionKey = 4  // is reverse mux
	trackedConnectionErrorKey ctx.SessionKey = 6  // used by observer to get outbound error
	timeoutOnlyKey            ctx.SessionKey = 8  // mux context's child contexts to only cancel when its own traffic times out
	allowedNetworkKey         ctx.SessionKey = 9  // muxcool server control incoming request tcp/udp
	mitmAlpn11Key             ctx.SessionKey = 11 // used by TLS dialer
	mitmServerNameKey         ctx.SessionKey = 12 // used by TLS dialer

	probeKey             ctx.SessionKey = 14 // Elarni: failover probe marker
	probeDialObserverKey ctx.SessionKey = 15 // Elarni: probe physical dial observer
	probeHeardKey        ctx.SessionKey = 17 // Elarni: whether a probe's server said anything
	udpFlowKey           ctx.SessionKey = 16 // Elarni: which flow of its app socket a UDP flow is
)

func ContextWithInbound(ctx context.Context, inbound *Inbound) context.Context {
	return context.WithValue(ctx, inboundSessionKey, inbound)
}

func InboundFromContext(ctx context.Context) *Inbound {
	if inbound, ok := ctx.Value(inboundSessionKey).(*Inbound); ok {
		return inbound
	}
	return nil
}

func ContextWithOutbounds(ctx context.Context, outbounds []*Outbound) context.Context {
	return context.WithValue(ctx, outboundSessionKey, outbounds)
}

func SubContextFromMuxInbound(ctx context.Context) context.Context {
	newOutbounds := []*Outbound{{}}

	content := ContentFromContext(ctx)
	newContent := Content{}
	if content != nil {
		newContent = *content
		if content.Attributes != nil {
			panic("content.Attributes != nil")
		}
	}
	return ContextWithContent(ContextWithOutbounds(ctx, newOutbounds), &newContent)
}

func OutboundsFromContext(ctx context.Context) []*Outbound {
	if outbounds, ok := ctx.Value(outboundSessionKey).([]*Outbound); ok {
		return outbounds
	}
	return nil
}

func ContextWithContent(ctx context.Context, content *Content) context.Context {
	return context.WithValue(ctx, contentSessionKey, content)
}

func ContentFromContext(ctx context.Context) *Content {
	if content, ok := ctx.Value(contentSessionKey).(*Content); ok {
		return content
	}
	return nil
}

// SkipFirstPayloadWait reports whether an outbound should send its request without waiting for the
// client's first bytes (Elarni): the server speaks first on that port, or sniffing already waited
// for the client and it sent nothing, so a second wait only delays the server's greeting.
func SkipFirstPayloadWait(ctx context.Context, dest net.Destination) bool {
	if protocol.ServerFirst(dest) {
		return true
	}
	content := ContentFromContext(ctx)
	return content != nil && content.ClientSilent
}

func SkipDNSResolveFromContext(ctx context.Context) bool {
	content := ContentFromContext(ctx)
	return content != nil && content.SkipDNSResolve
}

func ContextWithIsReverseMux(ctx context.Context, isReverseMux bool) context.Context {
	return context.WithValue(ctx, isReverseMuxKey, isReverseMux)
}

func IsReverseMuxFromContext(ctx context.Context) bool {
	if val, ok := ctx.Value(isReverseMuxKey).(bool); ok {
		return val
	}
	return false
}

func GetForcedOutboundTagFromContext(ctx context.Context) string {
	if ContentFromContext(ctx) == nil {
		return ""
	}
	return ContentFromContext(ctx).Attribute("forcedOutboundTag")
}

func SetForcedOutboundTagToContext(ctx context.Context, tag string) context.Context {
	if contentFromContext := ContentFromContext(ctx); contentFromContext == nil {
		ctx = ContextWithContent(ctx, &Content{})
	}
	ContentFromContext(ctx).SetAttribute("forcedOutboundTag", tag)
	return ctx
}

type TrackedRequestErrorFeedback interface {
	SubmitError(err error)
}

func SubmitOutboundErrorToOriginator(ctx context.Context, err error) {
	if errorTracker := ctx.Value(trackedConnectionErrorKey); errorTracker != nil {
		errorTracker := errorTracker.(TrackedRequestErrorFeedback)
		errorTracker.SubmitError(err)
	}
}

func TrackedConnectionError(ctx context.Context, tracker TrackedRequestErrorFeedback) context.Context {
	return context.WithValue(ctx, trackedConnectionErrorKey, tracker)
}

func ContextWithTimeoutOnly(ctx context.Context, only bool) context.Context {
	return context.WithValue(ctx, timeoutOnlyKey, only)
}

func TimeoutOnlyFromContext(ctx context.Context) bool {
	if val, ok := ctx.Value(timeoutOnlyKey).(bool); ok {
		return val
	}
	return false
}

func ContextWithAllowedNetwork(ctx context.Context, network net.Network) context.Context {
	return context.WithValue(ctx, allowedNetworkKey, network)
}

func AllowedNetworkFromContext(ctx context.Context) net.Network {
	if val, ok := ctx.Value(allowedNetworkKey).(net.Network); ok {
		return val
	}
	return net.Network_Unknown
}

func ContextWithMitmAlpn11(ctx context.Context, alpn11 bool) context.Context {
	return context.WithValue(ctx, mitmAlpn11Key, alpn11)
}

func MitmAlpn11FromContext(ctx context.Context) bool {
	if val, ok := ctx.Value(mitmAlpn11Key).(bool); ok {
		return val
	}
	return false
}

func ContextWithMitmServerName(ctx context.Context, serverName string) context.Context {
	return context.WithValue(ctx, mitmServerNameKey, serverName)
}

func MitmServerNameFromContext(ctx context.Context) string {
	if val, ok := ctx.Value(mitmServerNameKey).(string); ok {
		return val
	}
	return ""
}

// ContextWithProbe marks what is dialed with ctx as a failover probe of the server.
func ContextWithProbe(ctx context.Context) context.Context {
	return context.WithValue(ctx, probeKey, ctx)
}

// IsProbe reports whether ctx carries the failover probe marker set by ContextWithProbe.
func IsProbe(ctx context.Context) bool {
	return ctx.Value(probeKey) != nil
}

// DialsForProbe reports whether what is dialed with ctx is a probe's, by either of its marks. What a probe's flow left
// behind, as a tunnel, dials later with a context that has the marks (context.WithoutCancel) but outlived the probe.
func DialsForProbe(ctx context.Context) bool {
	probe, _ := ctx.Value(probeKey).(context.Context)
	observed, _ := ctx.Value(probeDialObserverKey).(observedProbe)
	for _, marked := range []context.Context{probe, observed.ctx} {
		if marked != nil && (marked.Err() == nil || ctx.Err() != nil) {
			return true
		}
	}
	return false
}

// ProbeDialObserver is invoked immediately before a physical socket connect or bind for a
// scheduled probe, receiving the dial context, network, and resolved remote address.
// Returning a non-nil error aborts the physical dial before any packet is sent.
type ProbeDialObserver func(ctx context.Context, network, address string) error

// observedProbe is an observer and the context of the probe it was attached to.
type observedProbe struct {
	ProbeDialObserver
	ctx context.Context
}

// ContextWithProbeDialObserver attaches obs to ctx so physical probe dials report their
// actual start time and resolved address to the shared probe scheduler.
func ContextWithProbeDialObserver(ctx context.Context, obs ProbeDialObserver) context.Context {
	if obs == nil {
		return ctx
	}
	return context.WithValue(ctx, probeDialObserverKey, observedProbe{obs, ctx})
}

// ProbeDialObserverFromContext returns the physical dial observer attached to ctx, if any.
func ProbeDialObserverFromContext(ctx context.Context) ProbeDialObserver {
	observed, _ := ctx.Value(probeDialObserverKey).(observedProbe)
	return observed.ProbeDialObserver
}

// ContextWithProbeHeard has heard set when the server of a probe dialed with ctx is heard, though the probe's page may
// not answer in time.
func ContextWithProbeHeard(ctx context.Context, heard *atomic.Bool) context.Context {
	return context.WithValue(ctx, probeHeardKey, heard)
}

// ProbeHeard notes that the server of the probe that dialed with ctx, if one did, was heard.
func ProbeHeard(ctx context.Context) {
	if heard, _ := ctx.Value(probeHeardKey).(*atomic.Bool); heard != nil {
		heard.Store(true)
	}
}

// UDPFlow tells a UDP flow from the others of the same source, which the inbound serves at the same time.
type UDPFlow struct {
	// Number is 0 for the first flow of a source.
	Number uint64
	// Target is what the flow's first destination is called at the server that an outbound sent the flow's id to;
	// nil without one.
	Target atomic.Pointer[net.Destination]
}

func ContextWithUDPFlow(ctx context.Context, flow *UDPFlow) context.Context {
	return context.WithValue(ctx, udpFlowKey, flow)
}

// UDPFlowFromContext returns the flow given with ContextWithUDPFlow, else nil.
func UDPFlowFromContext(ctx context.Context) *UDPFlow {
	flow, _ := ctx.Value(udpFlowKey).(*UDPFlow)
	return flow
}
