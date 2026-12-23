package dispatcher

import (
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

const maxSniffCacheBytes = 64 * 1024

var errSniffingTimeout = errors.New("timeout on sniffing")

type cachedReader struct {
	sync.Mutex
	reader     buf.TimeoutReader // *pipe.Reader or *buf.TimeoutWrapperReader
	cache      buf.MultiBuffer   // sniffed prefix, strictly bounded by maxSniffCacheBytes
	overflow   buf.MultiBuffer   // excess bytes preserved in exact FIFO order for dispatch
	pendingErr error             // error returned alongside non-empty data, surfaced after buffered bytes
	capped     bool
}

func (r *cachedReader) cacheLen() int32 {
	r.Lock()
	n := r.cache.Len()
	r.Unlock()
	return n
}

func (r *cachedReader) sniffCapped() bool {
	r.Lock()
	capped := r.capped || r.cache.Len() >= maxSniffCacheBytes
	r.Unlock()
	return capped
}

// splitMultiBufferPrefix splits mb into a prefix of at most maxBytes and the
// remaining overflow buffers, preserving exact byte order even when a single
// buffer spans the boundary or exceeds buf.Size.
func splitMultiBufferPrefix(mb buf.MultiBuffer, maxBytes int32) (prefix, overflow buf.MultiBuffer) {
	if mb.IsEmpty() || maxBytes <= 0 {
		return nil, mb
	}
	remaining := maxBytes
	for i, b := range mb {
		if b == nil || b.IsEmpty() {
			if b != nil {
				b.Release()
			}
			mb[i] = nil
			continue
		}
		n := b.Len()
		if n <= remaining {
			prefix = append(prefix, b)
			mb[i] = nil
			remaining -= n
			if remaining == 0 {
				overflow = mb[i+1:]
				break
			}
			continue
		}
		if b.UDP != nil {
			// Preserve UDP datagram boundaries rather than splitting mid-packet.
			overflow = mb[i:]
			break
		}
		chunk := buf.NewWithSize(remaining)
		copy(chunk.Extend(remaining), b.BytesTo(remaining))
		b.Advance(remaining)
		prefix = append(prefix, chunk)
		overflow = mb[i:]
		break
	}
	return prefix, overflow
}

func (r *cachedReader) Cache(b *buf.Buffer, deadline time.Duration) error {
	r.Lock()
	if r.capped || r.cache.Len() >= maxSniffCacheBytes {
		r.Unlock()
		return errSniffingTimeout
	}
	if r.pendingErr != nil {
		err := r.pendingErr
		r.Unlock()
		return err
	}
	r.Unlock()

	mb, err := r.reader.ReadMultiBufferTimeout(deadline)
	if mb.IsEmpty() {
		if mb != nil {
			buf.ReleaseMulti(mb)
		}
		if err != nil {
			return err
		}
		return nil
	}

	r.Lock()
	remaining := maxSniffCacheBytes - r.cache.Len()
	if remaining <= 0 {
		r.overflow, _ = buf.MergeMulti(r.overflow, mb)
		r.capped = true
	} else if mb.Len() > remaining {
		prefix, over := splitMultiBufferPrefix(mb, remaining)
		if !prefix.IsEmpty() {
			r.cache, _ = buf.MergeMulti(r.cache, prefix)
		}
		if !over.IsEmpty() {
			r.overflow, _ = buf.MergeMulti(r.overflow, over)
			r.capped = true
		}
	} else {
		r.cache, _ = buf.MergeMulti(r.cache, mb)
	}
	if r.cache.Len() >= maxSniffCacheBytes {
		r.capped = true
	}
	if err != nil && r.pendingErr == nil {
		r.pendingErr = err
	}
	b.Clear()
	rawBytes := b.Extend(min(r.cache.Len(), b.Cap()))
	n := r.cache.Copy(rawBytes)
	b.Resize(0, int32(n))
	r.Unlock()
	return nil
}

func (r *cachedReader) readInternal() (buf.MultiBuffer, error, bool) {
	r.Lock()
	defer r.Unlock()

	if !r.cache.IsEmpty() {
		mb := r.cache
		r.cache = nil
		return mb, nil, true
	}
	if !r.overflow.IsEmpty() {
		mb := r.overflow
		r.overflow = nil
		return mb, nil, true
	}
	if r.pendingErr != nil {
		err := r.pendingErr
		r.pendingErr = nil
		return nil, err, true
	}

	return nil, nil, false
}

func (r *cachedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if mb, err, ok := r.readInternal(); ok {
		return mb, err
	}

	return r.reader.ReadMultiBuffer()
}

func (r *cachedReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	if mb, err, ok := r.readInternal(); ok {
		return mb, err
	}

	return r.reader.ReadMultiBufferTimeout(timeout)
}

func (r *cachedReader) Interrupt() {
	r.Lock()
	if r.cache != nil {
		r.cache = buf.ReleaseMulti(r.cache)
	}
	if r.overflow != nil {
		r.overflow = buf.ReleaseMulti(r.overflow)
	}
	r.Unlock()
	if reader, ok := r.reader.(common.Interruptible); ok { // Elarni: a wrapped pipe too (WrapLink)
		reader.Interrupt()
	}
}

// DefaultDispatcher is a default implementation of Dispatcher.
type DefaultDispatcher struct {
	ohm    outbound.Manager
	router routing.Router
	policy policy.Manager
	stats  stats.Manager
	fdns   dns.FakeDNSEngine
	recent recentConnections
	quic   quicNames
	// Elarni: the open connections that the router routed, the lock that one check of them
	// against changed rules holds, and the number of such checks begun; dispatch takes the lock
	// only for a connection that a check may have missed (open_connections.go).
	open           openConnections
	rerouting      sync.Mutex
	generation     atomic.Uint64
	reapSeq        atomic.Uint64
	revocations    []ownerRevocation // under rerouting
	inFlightMu     sync.Mutex        // leaf lock: never acquire another lock under inFlightMu
	hasRevocations bool              // under inFlightMu (updated under rerouting -> inFlightMu)
	inFlight       map[uint64]int    // pinned reapSeq -> count of active pre-registration/loopback dispatches
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		d := new(DefaultDispatcher)
		if err := core.RequireFeatures(ctx, func(om outbound.Manager, router routing.Router, pm policy.Manager, sm stats.Manager, dc dns.Client) error {
			core.OptionalFeatures(ctx, func(fdns dns.FakeDNSEngine) {
				d.fdns = fdns
			})
			return d.Init(config.(*Config), om, router, pm, sm)
		}); err != nil {
			return nil, err
		}
		return d, nil
	}))
}

// Init initializes DefaultDispatcher.
func (d *DefaultDispatcher) Init(config *Config, om outbound.Manager, router routing.Router, pm policy.Manager, sm stats.Manager) error {
	d.ohm = om
	d.router = router
	d.policy = pm
	d.stats = sm
	return nil
}

// Type implements common.HasType.
func (*DefaultDispatcher) Type() interface{} {
	return routing.DispatcherType()
}

// Start implements common.Runnable.
func (d *DefaultDispatcher) Start() error {
	d.recent.reset()
	d.quic.reset()
	d.resetRevocations()
	return nil
}

// Close implements common.Closable.
func (d *DefaultDispatcher) Close() error {
	d.recent.close()
	// Elarni: a stopped core keeps none of its connections (open_connections.go).
	d.endOpenConnections()
	return nil
}

func (d *DefaultDispatcher) getLink(ctx context.Context) (*transport.Link, *transport.Link) {
	opt := pipe.OptionsFromContext(ctx)
	uplinkReader, uplinkWriter := pipe.New(opt...)
	downlinkReader, downlinkWriter := pipe.New(opt...)

	inboundLink := &transport.Link{
		Reader: downlinkReader,
		Writer: uplinkWriter,
	}

	outboundLink := &transport.Link{
		Reader: uplinkReader,
		Writer: downlinkWriter,
	}

	sessionInbound := session.InboundFromContext(ctx)
	var user *protocol.MemoryUser
	if sessionInbound != nil {
		user = sessionInbound.User
	}

	if user != nil && len(user.Email) > 0 {
		p := d.policy.ForLevel(user.Level)
		if p.Stats.UserUplink {
			name := "user>>>" + user.Email + ">>>traffic>>>uplink"
			if c, _ := d.stats.GetOrRegisterCounter(name); c != nil {
				inboundLink.Writer = &SizeStatWriter{
					Counter: c,
					Writer:  inboundLink.Writer,
				}
			}
		}
		if p.Stats.UserDownlink {
			name := "user>>>" + user.Email + ">>>traffic>>>downlink"
			if c, _ := d.stats.GetOrRegisterCounter(name); c != nil {
				outboundLink.Writer = &SizeStatWriter{
					Counter: c,
					Writer:  outboundLink.Writer,
				}
			}
		}

		if p.Stats.UserOnline {
			trackOnlineIP(ctx, d.stats, user.Email, sessionInbound.Source.Address.String())
		}
	}

	return inboundLink, outboundLink
}

func WrapLink(ctx context.Context, policyManager policy.Manager, statsManager stats.Manager, link *transport.Link) *transport.Link {
	sessionInbound := session.InboundFromContext(ctx)
	var user *protocol.MemoryUser
	if sessionInbound != nil {
		user = sessionInbound.User
	}

	link.Reader = &buf.TimeoutWrapperReader{Reader: link.Reader}

	if user != nil && len(user.Email) > 0 {
		p := policyManager.ForLevel(user.Level)
		if p.Stats.UserUplink {
			name := "user>>>" + user.Email + ">>>traffic>>>uplink"
			if c, _ := statsManager.GetOrRegisterCounter(name); c != nil {
				link.Reader.(*buf.TimeoutWrapperReader).Counter = c
			}
		}
		if p.Stats.UserDownlink {
			name := "user>>>" + user.Email + ">>>traffic>>>downlink"
			if c, _ := statsManager.GetOrRegisterCounter(name); c != nil {
				link.Writer = &SizeStatWriter{
					Counter: c,
					Writer:  link.Writer,
				}
			}
		}
		if p.Stats.UserOnline {
			trackOnlineIP(ctx, statsManager, user.Email, sessionInbound.Source.Address.String())
		}
	}

	return link
}

func trackOnlineIP(ctx context.Context, sm stats.Manager, email, ip string) {
	name := "user>>>" + email + ">>>online"
	if om, _ := sm.GetOrRegisterOnlineMap(name); om != nil {
		om.AddIP(ip)
		context.AfterFunc(ctx, func() { om.RemoveIP(ip) })
	}
}

func (d *DefaultDispatcher) shouldOverride(ctx context.Context, result SniffResult, request session.SniffingRequest, destination net.Destination) bool {
	domain := result.Domain()
	if domain == "" {
		return false
	}
	// Elarni: a target that already is a name (an HTTP CONNECT host, a SOCKS domain) is where the
	// connection goes. A different name in its first bytes does not route it.
	if request.RouteOnly && destination.Address.Family().IsDomain() {
		return false
	}
	if request.ExcludeForDomain != nil && request.ExcludeForDomain.MatchAny(strings.ToLower(domain)) {
		return false
	}
	if request.ExcludeForIP != nil && destination.Address.Family().IsIP() && request.ExcludeForIP.Match(destination.Address.IP()) {
		return false
	}
	protocolString := result.Protocol()
	if resComp, ok := result.(SnifferResultComposite); ok {
		protocolString = resComp.ProtocolForDomainResult()
	}
	for _, p := range request.OverrideDestinationForProtocol {
		if strings.HasPrefix(protocolString, p) || strings.HasPrefix(p, protocolString) {
			return true
		}
		if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && protocolString != "bittorrent" && p == "fakedns" &&
			fkr0.IsIPInIPPool(destination.Address) {
			errors.LogInfo(ctx, "Using sniffer ", protocolString, " since the fake DNS missed")
			return true
		}
		if resultSubset, ok := result.(SnifferIsProtoSubsetOf); ok {
			if resultSubset.IsProtoSubsetOf(p) {
				return true
			}
		}
	}

	return false
}

func sourceOf(ctx context.Context) net.Destination {
	if inbound := session.InboundFromContext(ctx); inbound != nil {
		return inbound.Source
	}
	return net.Destination{}
}

// followQUIC remembers the name a flow is routed by whose first packet is QUIC: the sniffed one, or its target's
// own (FakeDNS, a SOCKS domain). A flow whose first packet tells nothing is routed as the QUIC connection that
// its two sockets had before.
func (d *DefaultDispatcher) followQUIC(ctx context.Context, ob *session.Outbound, content *session.Content, result SniffResult, err error, destination net.Destination) net.Destination {
	if err == nil && result.Protocol() == "quic" {
		d.quic.remember(sourceOf(ctx), ob.OriginalTarget, destination.Address.String())
		return destination
	}
	if err == nil && result.Protocol() != "fakedns" {
		return destination
	}
	return d.resumedQUIC(ctx, sourceOf(ctx), ob, content, destination)
}

// resumedQUIC gives a UDP flow with no readable first packet the protocol, and for routing only the name, that
// its two sockets used for a QUIC connection before its flow ended. A target that has a name keeps it.
func (d *DefaultDispatcher) resumedQUIC(ctx context.Context, source net.Destination, ob *session.Outbound, content *session.Content, destination net.Destination) net.Destination {
	name := d.quic.recall(source, ob.OriginalTarget)
	if name == "" {
		return destination
	}
	// Elarni: a rule may ask for the protocol with the name
	content.Protocol = "quic"
	request := content.SniffingRequest
	if !request.RouteOnly || !destination.Address.Family().IsIP() || !slices.Contains(request.OverrideDestinationForProtocol, "quic") {
		return destination
	}
	errors.LogInfo(ctx, "resumed QUIC connection of ", name)
	destination.Address = net.ParseAddress(name)
	ob.RouteTarget = destination
	return destination
}

// pinned returns ctx for a flow that enters here (Elarni): the server in use, its rules and its
// DNS are the flow's from now, before its first bytes are waited for, and stay its own when an
// outbound sends it back in (routing.Pinner).
func (d *DefaultDispatcher) pinned(ctx context.Context) context.Context {
	if pinner, ok := d.router.(routing.Pinner); ok {
		return pinner.Pin(ctx)
	}
	return ctx
}

// Dispatch implements routing.Dispatcher.
func (d *DefaultDispatcher) Dispatch(ctx context.Context, destination net.Destination) (*transport.Link, error) {
	if !destination.IsValid() {
		panic("Dispatcher: Invalid destination.")
	}
	// Elarni: read before pinning the router snapshot, so a per-app rule reload or owner-scoped
	// reap that runs during sniffing or before registration is always caught by dispatchTracked.
	generation := d.generation.Load()
	reapSeq, finishInFlight := d.beginInFlightDispatch()
	ctx = d.pinned(ctx)
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		outbounds = []*session.Outbound{{}}
		ctx = session.ContextWithOutbounds(ctx, outbounds)
	}
	ob := outbounds[len(outbounds)-1]
	ob.OriginalTarget = destination
	ob.Target = destination
	content := session.ContentFromContext(ctx)
	if content == nil {
		content = new(session.Content)
		ctx = session.ContextWithContent(ctx, content)
	}

	sniffingRequest := content.SniffingRequest
	inbound, outbound := d.getLink(ctx)
	if !sniffingRequest.Enabled {
		go d.routedDispatchAt(ctx, outbound, destination, generation, reapSeq, finishInFlight)
	} else {
		go func() {
			cReader := &cachedReader{
				reader: outbound.Reader.(*pipe.Reader),
			}
			outbound.Reader = cReader
			result, err := sniffer(ctx, cReader, sniffingRequest.MetadataOnly, destination)
			if err == nil {
				content.Protocol = result.Protocol()
			}
			if err == nil && d.shouldOverride(ctx, result, sniffingRequest, destination) {
				domain := result.Domain()
				errors.LogInfo(ctx, "sniffed domain: ", domain)
				destination.Address = net.ParseAddress(domain)
				protocol := result.Protocol()
				if resComp, ok := result.(SnifferResultComposite); ok {
					protocol = resComp.ProtocolForDomainResult()
				}
				isFakeIP := false
				if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && fkr0.IsIPInIPPool(ob.Target.Address) {
					isFakeIP = true
				}
				if sniffingRequest.RouteOnly && protocol != "fakedns" && protocol != "fakedns+others" && !isFakeIP {
					ob.RouteTarget = destination
				} else {
					ob.Target = destination
				}
			}
			destination = d.followQUIC(ctx, ob, content, result, err, destination)
			d.routedDispatchAt(ctx, outbound, destination, generation, reapSeq, finishInFlight)
		}()
	}
	return inbound, nil
}

// DispatchLink implements routing.Dispatcher.
func (d *DefaultDispatcher) DispatchLink(ctx context.Context, destination net.Destination, outbound *transport.Link) error {
	if !destination.IsValid() {
		return errors.New("Dispatcher: Invalid destination.")
	}
	// Elarni: read before pinning the router snapshot, so a per-app rule reload or owner-scoped
	// reap that runs during sniffing or before registration is always caught by dispatchTracked.
	generation := d.generation.Load()
	reapSeq, finishInFlight := d.beginInFlightDispatch()
	ctx = d.pinned(ctx)
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		outbounds = []*session.Outbound{{}}
		ctx = session.ContextWithOutbounds(ctx, outbounds)
	}
	ob := outbounds[len(outbounds)-1]
	ob.OriginalTarget = destination
	ob.Target = destination
	content := session.ContentFromContext(ctx)
	if content == nil {
		content = new(session.Content)
		ctx = session.ContextWithContent(ctx, content)
	}
	outbound = WrapLink(ctx, d.policy, d.stats, outbound)
	sniffingRequest := content.SniffingRequest
	if !sniffingRequest.Enabled {
		d.routedDispatchAt(ctx, outbound, destination, generation, reapSeq, finishInFlight)
	} else {
		cReader := &cachedReader{
			reader: outbound.Reader.(buf.TimeoutReader),
		}
		outbound.Reader = cReader
		result, err := sniffer(ctx, cReader, sniffingRequest.MetadataOnly, destination)
		if err == nil {
			content.Protocol = result.Protocol()
		}
		if err == nil && d.shouldOverride(ctx, result, sniffingRequest, destination) {
			domain := result.Domain()
			errors.LogInfo(ctx, "sniffed domain: ", domain)
			destination.Address = net.ParseAddress(domain)
			protocol := result.Protocol()
			if resComp, ok := result.(SnifferResultComposite); ok {
				protocol = resComp.ProtocolForDomainResult()
			}
			isFakeIP := false
			if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && fkr0.IsIPInIPPool(ob.Target.Address) {
				isFakeIP = true
			}
			if sniffingRequest.RouteOnly && protocol != "fakedns" && protocol != "fakedns+others" && !isFakeIP {
				ob.RouteTarget = destination
			} else {
				ob.Target = destination
			}
		}
		destination = d.followQUIC(ctx, ob, content, result, err, destination)
		d.routedDispatchAt(ctx, outbound, destination, generation, reapSeq, finishInFlight)
	}

	return nil
}

func sniffer(ctx context.Context, cReader *cachedReader, metadataOnly bool, destination net.Destination) (SniffResult, error) {
	payload := buf.NewWithSize(32767)
	defer payload.Release()

	sniffer := NewSniffer(ctx)

	metaresult, metadataErr := sniffer.SniffMetadata(ctx)

	if metadataOnly || protocol.ServerFirst(destination) {
		return metaresult, metadataErr
	}

	contentResult, contentErr := func() (SniffResult, error) {
		cacheDeadline := 200 * time.Millisecond
		totalAttempt := 0
		for {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			default:
				prevLen := payload.Len()
				cachingStartingTimeStamp := time.Now()
				err := cReader.Cache(payload, cacheDeadline)
				if err != nil {
					return nil, err
				}
				cachingTimeElapsed := time.Since(cachingStartingTimeStamp)
				cacheDeadline -= cachingTimeElapsed

				if !payload.IsEmpty() {
					result, err := sniffer.Sniff(ctx, payload.Bytes(), destination.Network)
					switch err {
					case common.ErrNoClue: // No Clue: protocol not matches, and sniffer cannot determine whether there will be a match or not
						totalAttempt++
					case protocol.ErrProtoNeedMoreData: // Protocol Need More Data: protocol matches, but need more data to complete sniffing
						// Stop once the sniffable prefix can no longer grow or retained cache hit its cap;
						// all cached and overflow bytes stay intact in cReader for dispatch.
						if payload.Len() >= payload.Cap() || cReader.sniffCapped() || payload.Len() <= prevLen {
							return nil, errSniffingTimeout
						}
					default:
						return result, err
					}
				} else {
					totalAttempt++
				}
				if totalAttempt >= 2 || cacheDeadline <= 0 || cReader.sniffCapped() {
					return nil, errSniffingTimeout
				}
			}
		}
	}()
	if (contentErr == buf.ErrReadTimeout || contentErr == errSniffingTimeout) && payload.IsEmpty() && destination.Network == net.Network_TCP {
		// Elarni: the client sent nothing for the whole window (a server-first protocol), so its outbound need not wait for it again.
		if content := session.ContentFromContext(ctx); content != nil {
			content.ClientSilent = true
		}
	}
	if contentErr != nil && metadataErr == nil {
		return metaresult, nil
	}
	if contentErr == nil && metadataErr == nil {
		return CompositeResult(metaresult, contentResult), nil
	}
	return contentResult, contentErr
}

func (d *DefaultDispatcher) routedDispatch(ctx context.Context, link *transport.Link, destination net.Destination) {
	reapSeq, finishInFlight := d.beginInFlightDispatch()
	d.routedDispatchAt(ctx, link, destination, d.generation.Load(), reapSeq, finishInFlight)
}

func (d *DefaultDispatcher) routedDispatchAt(ctx context.Context, link *transport.Link, destination net.Destination, generation, reapSeq uint64, finishInFlight func()) {
	defer finishInFlight()
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]

	var handler outbound.Handler

	routingLink := routing_session.AsRoutingContext(ctx)
	inTag := routingLink.GetInboundTag()
	isPickRoute := 0
	ruleTag := ""
	var pickedRoute routing.Route
	if forcedOutboundTag := session.GetForcedOutboundTagFromContext(ctx); forcedOutboundTag != "" {
		ctx = session.SetForcedOutboundTagToContext(ctx, "")
		if h := d.ohm.GetHandler(forcedOutboundTag); h != nil {
			isPickRoute = 1
			errors.LogInfo(ctx, "taking platform initialized detour [", forcedOutboundTag, "] for [", destination, "]")
			handler = h
		} else {
			errors.LogError(ctx, "non existing tag for platform initialized detour: ", forcedOutboundTag)
			common.Close(link.Writer)
			common.Interrupt(link.Reader)
			return
		}
	} else if d.router != nil {
		var route routing.Route
		var err error
		if resolver, ok := d.router.(interface {
			PickRouteHandler(routing.Context) (routing.Route, outbound.Handler, error)
		}); ok {
			route, handler, err = resolver.PickRouteHandler(routingLink)
		} else {
			route, err = d.router.PickRoute(routingLink)
			if err == nil {
				handler = d.ohm.GetHandler(route.GetOutboundTag())
			}
		}
		if err == nil {
			outTag := route.GetOutboundTag()
			if handler != nil {
				isPickRoute = 2
				pickedRoute = route
				ruleTag = route.GetRuleTag()
				if route.GetRuleTag() == "" {
					errors.LogInfo(ctx, "taking detour [", outTag, "] for [", destination, "]")
				} else {
					errors.LogInfo(ctx, "Hit route rule: [", route.GetRuleTag(), "] so taking detour [", outTag, "] for [", destination, "]")
				}
			} else {
				errors.LogWarning(ctx, "non existing outTag: ", outTag)
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return // DO NOT CHANGE: the traffic shouldn't be processed by default outbound if the specified outbound tag doesn't exist (yet), e.g., VLESS Reverse Proxy
			}
		} else {
			if err != common.ErrNoClue {
				errors.LogErrorInner(ctx, err, "failed to pick route for ", destination)
			}
			errors.LogInfo(ctx, "default route for ", destination)
		}
	}

	if handler == nil {
		handler = d.ohm.GetDefaultHandler()
	}

	if handler == nil {
		errors.LogInfo(ctx, "default outbound handler not exist")
		common.Close(link.Writer)
		common.Interrupt(link.Reader)
		return
	}

	ob.Tag = handler.Tag()
	// Elarni: capture the pinned decision's immutable logical ownership at dispatch time so
	// outbound health, open-connection reaping, UDP flow routes, and connection history all
	// attribute the flow to its logical owner rather than mutable active state.
	ownership := buildFlowOwnership(ctx, pickedRoute, ruleTag, handler, isPickRoute)
	ctx = routing.ContextWithFlowOwner(ctx, ownership.OwnerKey())
	if flow := routing_session.FlowRouteFromContext(ctx); flow != nil {
		noteFlowRoute(flow, routingLink, handler, ownership)
	}
	if accessMessage := log.AccessMessageFromContext(ctx); accessMessage != nil {
		if tag := handler.Tag(); tag != "" {
			if inTag == "" {
				accessMessage.Detour = tag
			} else if isPickRoute == 1 {
				accessMessage.Detour = inTag + " ==> " + tag
			} else if isPickRoute == 2 {
				accessMessage.Detour = inTag + " -> " + tag
			} else {
				accessMessage.Detour = inTag + " >> " + tag
			}
		}
		log.Record(accessMessage)
	}

	if decision, ok := routingLink.(*routing_session.Context); ok {
		isProbe := session.IsProbe(ctx)
		if !isProbe {
			d.recent.recordOwned(uint32(c.IDFromContext(ctx)), decision, destination, handler, ruleTag, ownership)
		}
		// Elarni: a live per-app change ends the open connections whose route it moves. Only the
		// router's user decisions are kept: a platform's detour or probe does not follow the rules.
		if d.router != nil && isPickRoute != 1 && !isProbe {
			d.dispatchTracked(ctx, decision, generation, reapSeq, finishInFlight, strings.HasPrefix(ruleTag, perAppRulePrefix), ownership, handler, link)
			return
		}
	}
	finishInFlight()
	handler.Dispatch(ctx, link)
}

func isDirectHandler(handler outbound.Handler) bool {
	if handler == nil {
		return false
	}
	if settings := handler.ProxySettings(); settings != nil {
		return settings.Type == "xray.proxy.freedom.Config"
	}
	return strings.EqualFold(handler.Tag(), "direct") || strings.EqualFold(handler.Tag(), "elarni-direct")
}

// buildFlowOwnership captures the immutable pinned logical owner of a single routing hop from
// ctx's pinned snapshot, the matched route, and the resolved outbound handler.
func buildFlowOwnership(ctx context.Context, route routing.Route, ruleTag string, handler outbound.Handler, isPickRoute int) routing.FlowOwnership {
	selectedTag := ""
	if handler != nil {
		selectedTag = handler.Tag()
	}
	ownership := routing.FlowOwnership{
		SelectedTag: selectedTag,
		RuleTag:     ruleTag,
	}
	var recoveryBalancer string
	if pinned := routing.PolicyPinnedFromContext(ctx); pinned != nil {
		ownership.RuleSet = pinned.RuleSet()
		ownership.RecoverySequence = pinned.RecoverySequence()
		ownership.RouteGeneration = pinned.RouteGeneration()
		if pinned.HasPolicies() {
			ownership.HasPolicies = true
			ownership.ManifestRevision = pinned.ManifestRevision()
		}
		recoveryBalancer = pinned.RecoveryBalancer()
	} else if pinned, ok := routing.PinnedFromContext(ctx).(routing.Pinned); ok && pinned != nil {
		ownership.RuleSet = pinned.RuleSet()
		ownership.RecoverySequence = pinned.Move()
	}

	if pr, ok := route.(routing.PolicyRoute); ok && pr != nil {
		ownership.Balancer = pr.BalancerTag()
		ownership.PolicyGroup = pr.PolicyGroup()
		ownership.GroupGeneration = pr.GroupGeneration()
		if rg := pr.RouteGeneration(); rg != 0 {
			ownership.RouteGeneration = rg
		}
	}

	switch {
	case isPickRoute == 1:
		if existing, ok := routing.FlowOwnerFromContext(ctx); ok && existing.Role != routing.FlowOwnerUnknown {
			ownership.Role = existing.Role
			if ownership.PolicyGroup == "" {
				ownership.PolicyGroup = existing.PolicyGroup
			}
			if ownership.Balancer == "" {
				ownership.Balancer = existing.Balancer
			}
		} else if isDirectHandler(handler) {
			ownership.Role = routing.FlowOwnerDirect
		} else {
			ownership.Role = routing.FlowOwnerFixed
		}
	case ownership.PolicyGroup != "":
		ownership.Role = routing.FlowOwnerPolicyGroup
	case strings.HasPrefix(ruleTag, perAppRulePrefix):
		ownership.Role = routing.FlowOwnerPerApp
	case ownership.Balancer != "" && (recoveryBalancer == "" || ownership.Balancer == recoveryBalancer):
		ownership.Role = routing.FlowOwnerRecovery
	case isDirectHandler(handler):
		ownership.Role = routing.FlowOwnerDirect
	default:
		ownership.Role = routing.FlowOwnerFixed
	}
	return ownership
}
