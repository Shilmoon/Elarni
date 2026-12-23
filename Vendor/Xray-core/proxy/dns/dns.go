package dns

import (
	"context"
	"encoding/binary"
	go_errors "errors"
	"io"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	dns_proto "github.com/xtls/xray-core/common/protocol/dns"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/net/dns/dnsmessage"
)

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		h := new(Handler)
		if err := core.RequireFeatures(ctx, func(dnsClient dns.Client, policyManager policy.Manager) error {
			core.OptionalFeatures(ctx, func(fdns dns.FakeDNSEngine) {
				h.fdns = fdns
			})
			return h.Init(config.(*Config), dnsClient, policyManager)
		}); err != nil {
			return nil, err
		}
		if instance := core.FromContext(ctx); instance != nil {
			if err := core.RequireFeatures(ctx, func(router routing.Router, handlers outbound.Manager) error {
				// Elarni: a router that holds the rules of several tunnels tells which is in use
				// for each query, and the tunnel of any of them may ask for the IPv6 check
				// (rule_sets.go).
				h.router = router
				h.handlers = handlers
				h.pinner, _ = router.(routing.Pinner)
				h.newIPv6 = func() *ipv6Check {
					c := newIPv6Check(dialThrough(instance), routeThrough(router, handlers), ownRouteThrough(router, handlers, net.FindProcess), publicIPv6Services())
					c.routePinned = routePinnedThrough(router, handlers)
					return c
				}
				if config.(*Config).CheckIpv6 {
					h.ipv6 = h.newIPv6()
				}
				return nil
			}); err != nil {
				return nil, err
			}
		}
		return h, nil
	}))
}

type DNSRule struct {
	action  RuleAction
	qTypes  []uint16
	qRanges net.MemoryPortList // Elarni
	domains geodata.DomainMatcher
	rCode   dnsmessage.RCode
}

func (r *DNSRule) matchQType(qType uint16) bool {
	if len(r.qTypes) == 0 && len(r.qRanges) == 0 {
		return true
	}
	for _, t := range r.qTypes {
		if t == qType {
			return true
		}
	}
	return r.qRanges.Contains(net.Port(qType))
}

func (r *DNSRule) Apply(qType uint16, domain string) bool {
	if !r.matchQType(qType) {
		return false
	}
	return r.domains == nil || r.domains.MatchAny(strings.TrimSuffix(strings.ToLower(domain), "."))
}

type ownLinkVerifier interface {
	IsOwnLink(ctx context.Context) bool
}

type Handler struct {
	client          dns.Client
	fdns            dns.FakeDNSEngine
	ownLinkVerifier ownLinkVerifier
	rewriteServer   net.Destination
	timeout         time.Duration
	rules           []*DNSRule
	// Elarni: set with checkIPv6, see ipv6_check.go
	ipv6 *ipv6Check
	// Elarni: the router, where it holds the rules of several tunnels, and what the tunnels of
	// the other rule sets set for this outbound, by the set's name (rule_sets.go). The IPv6 check
	// is made for a set that asks for it also when the tunnel's own settings do not.
	router       routing.Router
	handlers     outbound.Manager
	pinner       routing.Pinner
	setsMu       sync.Mutex
	sets         map[string]*settings
	newIPv6      func() *ipv6Check
	ownSkipsIPv6 bool
	// the last move a default/Recovery query's AAAA answer was checked under
	checkedMove atomic.Uint64
	// optional upper bound on active per-link forwarded/scoped upstreams (0 uses safe default)
	maxUpstreams int
}

// SetMaxUpstreams bounds active per-link forwarded and scoped DNS upstreams (0 restores defaults).
func (h *Handler) SetMaxUpstreams(limit int) {
	h.setsMu.Lock()
	h.maxUpstreams = limit
	h.setsMu.Unlock()
}

func (h *Handler) upstreamLimit(scoped bool, hasPolicies bool) int {
	h.setsMu.Lock()
	limit := h.maxUpstreams
	h.setsMu.Unlock()
	if limit > 0 {
		return limit
	}
	if scoped && !hasPolicies {
		return maxScopedUpstreams
	}
	return defaultMaxUpstreams
}

func (h *Handler) Init(config *Config, dnsClient dns.Client, policyManager policy.Manager) error {
	h.client = dnsClient
	h.timeout = policyManager.ForLevel(config.UserLevel).Timeouts.ConnectionIdle

	if v, ok := dnsClient.(ownLinkVerifier); ok {
		h.ownLinkVerifier = v
	}

	if config.RewriteServer != nil {
		h.rewriteServer = config.RewriteServer.AsDestination()
	}

	rules, err := buildRules(config)
	if err != nil {
		return err
	}
	h.rules = rules
	return nil
}

// Close implements common.Closable (Elarni): the IPv6 check ends with the handler's core.
func (h *Handler) Close() error {
	if h.ipv6 != nil {
		h.ipv6.close()
	}
	return nil
}

func (h *Handler) isOwnLink(ctx context.Context) bool {
	return h.ownLinkVerifier != nil && h.ownLinkVerifier.IsOwnLink(ctx)
}

// fromHosts reports whether client answers domain from its static hosts.
func fromHosts(client dns.Client, domain string) bool {
	hosts, ok := client.(dns.HostsLookup)
	return ok && len(hosts.LookupHosts(domain)) != 0
}

// A forwarded wire message must not carry a second, unlisted question.
func singleSystemQuestion(query []byte) bool {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil || header.Response || header.OpCode != 0 {
		return false
	}
	q, err := parser.Question()
	if err != nil || q.Class != dnsmessage.ClassINET {
		return false
	}
	_, err = parser.Question()
	return err == dnsmessage.ErrSectionDone
}

// parseQuery also returns the UDP payload size the query's OPT record announces, 0 without one.
func parseQuery(b []byte) (id uint16, qType dnsmessage.Type, domain string, ednsSize uint16, ok bool) {
	var parser dnsmessage.Parser
	header, err := parser.Start(b)
	if err != nil {
		errors.LogInfoInner(context.Background(), err, "parser start")
		return
	}
	id = header.ID
	q, err := parser.Question()
	if err != nil {
		errors.LogInfoInner(context.Background(), err, "question")
		return
	}
	qType = q.Type
	domain = q.Name.String()
	ok = true
	if parser.SkipAllQuestions() != nil || parser.SkipAllAnswers() != nil || parser.SkipAllAuthorities() != nil {
		return
	}
	for {
		h, err := parser.AdditionalHeader()
		if err != nil {
			return
		}
		if h.Type == dnsmessage.TypeOPT {
			ednsSize = uint16(h.Class)
			return
		}
		if parser.SkipAdditional() != nil {
			return
		}
	}
}

// udpAnswerLimit is the largest answer a UDP asker takes: 512 bytes, or the size its OPT record
// announces within 512..1232 (RFC 6891 counts less than 512 as 512; 1232 avoids fragmentation).
func udpAnswerLimit(ednsSize uint16) int {
	return min(max(int(ednsSize), 512), 1232)
}

// Process implements proxy.Outbound.
func (h *Handler) Process(ctx context.Context, link *transport.Link, d internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("invalid outbound")
	}
	ob.Name = "dns"

	srcNetwork := ob.Target.Network
	inboundTag := ""
	// Elarni: who asks, for the IPv6 check. The query's socket sent it to the address the
	// dispatcher was given, before any sniffing changed the target. A query that no loopback
	// re-entered, as Windows and Linux send the TUN's here, came in by its own inbound.
	var asker dnsAsker
	if inbound := session.InboundFromContext(ctx); inbound != nil {
		inboundTag = inbound.Tag
		server := ob.Target
		if ob.OriginalTarget.IsValid() {
			server = ob.OriginalTarget
		}
		origin := inbound.OriginTag
		if origin == "" {
			origin = inbound.Tag
		}
		asker = dnsAsker{tag: origin, source: inbound.Source, network: srcNetwork, server: server, owner: inbound.Owner}
	}

	// Elarni: the flow as it came, for what each query is handled by (rule_sets.go); ctx may
	// become one that only times out.
	flow := ctx

	var reader dns_proto.MessageReader
	var writer dns_proto.MessageWriter
	if srcNetwork == net.Network_TCP {
		reader = dns_proto.NewTCPReader(link.Reader)
		writer = &dns_proto.TCPWriter{
			Writer: link.Writer,
		}
	} else {
		reader = &dns_proto.UDPReader{
			Reader: link.Reader,
		}
		writer = &dns_proto.UDPWriter{
			Writer: link.Writer,
		}
	}

	if session.TimeoutOnlyFromContext(ctx) {
		ctx = context.Background()
	}

	ctx, cancel := context.WithCancel(ctx)
	hasPolicies := false
	if pp, ok := h.pinner.(routing.PolicyPinner); ok {
		if snap := pp.Snapshot(); snap != nil && snap.HasPolicies() {
			hasPolicies = true
		}
	} else if snap := routing.PolicyPinnedFromContext(flow); snap != nil && snap.HasPolicies() {
		hasPolicies = true
	}
	// Elarni: the connections to the resolvers queries are sent on to, keyed by compact F5
	// routing.DNSContextKey (rule_sets.go).
	ended := make(chan error, 1)
	sent := &upstreams{
		target:      ob.Target,
		srcNetwork:  srcNetwork,
		dialer:      d,
		hasPolicies: hasPolicies,
		limit:       h.upstreamLimit(false, hasPolicies),
		failReply: func(q pendingQuery) {
			if ctx.Err() == nil && q.protected && q.domain != "" {
				_ = h.rejectNonIPQuery(q.id, q.qType, q.domain, writer, dnsmessage.RCodeServerFailure)
			}
		},
		ended: func(err error) {
			select {
			case ended <- err:
			default:
			}
		},
	}
	terminate := func() {
		cancel()
		sent.close()
	}
	timer := signal.CancelAfterInactivity(ctx, terminate, h.timeout)
	defer timer.SetTimeout(0)
	sent.replies = func(b *buf.Buffer) error {
		timer.Update()
		return writer.WriteMessage(b)
	}

	// Elarni: a query for a name that the DNS client's domain rules give a server other than dest
	// goes to that server, over an upstream of its own that the link makes on first use.
	scoped := &scopedUpstreams{limit: h.upstreamLimit(true, hasPolicies)}
	defer scoped.closeAll()
	// A dial through a dialer proxy is dispatched on a goroutine of its own, which writes its detour
	// into the context's access message and appends to the context's outbounds. Concurrent F5
	// owner dials may run beside each other, so each gets its own copy of the message, clipped
	// outbounds, compact F5 DNSContextKey, FlowOwner, and pinned egress when applicable.
	var accessMessage *log.AccessMessage
	if message := log.AccessMessageFromContext(ctx); message != nil {
		snapshot := *message
		accessMessage = &snapshot
	}
	dialContext := func(now context.Context, key routing.DNSContextKey) context.Context {
		dialCtx := ctx
		if pinned := routing.PinnedFromContext(now); pinned != nil {
			dialCtx = routing.ContextWithPinned(dialCtx, pinned)
		}
		if !key.IsZero() {
			dialCtx = routing.ContextWithDNSContext(dialCtx, key)
		}
		if !key.Owner.IsZero() {
			dialCtx = routing.ContextWithFlowOwner(dialCtx, key.Owner)
		}
		if (key.PinEgress() || routing.DNSEgressPinnedFromContext(now)) && key.Member != "" {
			if orig := session.ContentFromContext(dialCtx); orig != nil {
				copied := *orig
				copied.Attributes = maps.Clone(orig.Attributes)
				dialCtx = session.ContextWithContent(dialCtx, &copied)
			} else {
				dialCtx = session.ContextWithContent(dialCtx, &session.Content{})
			}
			dialCtx = session.SetForcedOutboundTagToContext(dialCtx, key.Member)
		}
		if accessMessage != nil {
			own := *accessMessage
			dialCtx = log.ContextWithAccessMessage(dialCtx, &own)
		}
		if outbounds := session.OutboundsFromContext(dialCtx); len(outbounds) > 0 {
			dialCtx = session.ContextWithOutbounds(dialCtx, slices.Clip(outbounds))
		}
		return dialCtx
	}
	// sendLoop forwards queued queries to u off the request loop, so a slow or hanging scoped dial
	// never stalls reading other queries (such as hijacked A/AAAA or default-upstream ones) on the
	// same flow.
	sendLoop := func(key scopedKey, u *scopedUpstream) {
		defer scoped.drop(key, u)
		for q := range u.send {
			if err := u.writer.WriteMessage(q.msg); err != nil {
				// The writer released q.msg. Atomically failClose u before draining u.send so
				// every still-pending protected query (including earlier written and queued ones)
				// gets exactly one SERVFAIL without racing pump.
				errors.LogInfoInner(ctx, err, "failed to forward a DNS query for ", q.domain, " to ", key.server)
				pending := scoped.failDrop(key, u)
				for rest := range u.send {
					rest.msg.Release()
				}
				if ctx.Err() == nil {
					for _, pq := range pending {
						_ = h.rejectNonIPQuery(pq.id, pq.qType, pq.domain, writer, dnsmessage.RCodeServerFailure)
					}
				}
				return
			}
		}
	}
	// pump hands the answers of u, the upstream for key, to the asker until u ends, and then drops
	// it, so that the next query for server dials again.
	pump := func(key scopedKey, u *scopedUpstream) {
		defer scoped.drop(key, u)
		if _, open := <-u.conn.connReady; !open {
			return
		}
		truncateForUDP := srcNetwork != net.Network_TCP && key.server.Network == net.Network_TCP
		for {
			b, err := u.reader.ReadMessage()
			if err != nil {
				pending := scoped.failDrop(key, u)
				if ctx.Err() == nil {
					for _, pq := range pending {
						_ = h.rejectNonIPQuery(pq.id, pq.qType, pq.domain, writer, dnsmessage.RCodeServerFailure)
					}
				}
				return
			}
			var respID uint16
			hasID := b.Len() >= 2
			limit := 512
			if hasID {
				respID = binary.BigEndian.Uint16(b.Bytes()[:2])
				var deliver bool
				limit, deliver = u.completeQuery(respID)
				if !deliver {
					// Concurrent failClose already claimed this protected query ID to emit SERVFAIL.
					b.Release()
					continue
				}
			}
			timer.Update()
			if truncateForUDP && int(b.Len()) > limit {
				truncated, ok := truncateUDPResponse(b.Bytes())
				b.Release()
				if !ok {
					continue
				}
				b = truncated
			}
			if err := writer.WriteMessage(b); err != nil {
				return
			}
		}
	}
	// scopedFor returns the upstream for a query for domain, its server, whether domain matched
	// a scoped resolver distinct from the default upstream, and any admission error. When matched
	// is true, the caller must never fall back to the default upstream even if the scoped pool is
	// exhausted or closed.
	scopedFor := func(now context.Context, set *settings, domain string, dnsKey routing.DNSContextKey) (net.Destination, *scopedUpstream, bool, error) {
		lookup, ok := h.resolver(now).(dns.ServerLookup)
		if !ok {
			return net.Destination{}, nil, false, nil
		}
		server, ok := lookup.ServerFor(domain)
		if !ok {
			return net.Destination{}, nil, false, nil
		}
		if server.Network == net.Network_Unknown {
			server.Network = srcNetwork
		}
		dest := ob.Target
		if set.rewriteServer.Network != net.Network_Unknown {
			dest.Network = set.rewriteServer.Network
		}
		if set.rewriteServer.Address != nil {
			dest.Address = set.rewriteServer.Address
		}
		if set.rewriteServer.Port != 0 {
			dest.Port = set.rewriteServer.Port
		}
		if server == dest {
			return net.Destination{}, nil, false, nil
		}
		key := scopedKey{pinned: dnsKey, server: server}
		u, made, err := scoped.getWithError(key, recoverySequenceFromContext(now), func() *scopedUpstream {
			dialCtx, dialCancel := context.WithCancel(dialContext(now, dnsKey))
			upstream := &scopedUpstream{
				conn: &outboundConn{
					dialer: func() (stat.Connection, error) {
						return d.Dial(dialCtx, server)
					},
					connReady: make(chan struct{}, 1),
				},
				cancel: dialCancel,
				send:   make(chan scopedQuery, scopedSendQueueSize),
			}
			upstream.reader, upstream.writer = upstreamMessages(upstream.conn, server.Network)
			return upstream
		})
		if err != nil {
			return server, nil, true, err
		}
		if made {
			errors.LogInfo(ctx, "handling DNS traffic for ", domain, " to ", server)
			go sendLoop(key, u)
			go pump(key, u)
		}
		return server, u, true, nil
	}

	// forward sends b, a query for domain that the rules let through, on to its resolver: the
	// scoped one its domain rules name, or the default upstream. forwardMu keeps the request loop
	// and a query System DNS did not answer (systemOrForward) from writing to one at once.
	var forwardMu sync.Mutex
	forward := func(now context.Context, set *settings, b *buf.Buffer, qType dnsmessage.Type, domain string, id uint16, ednsSize uint16) error {
		forwardMu.Lock()
		defer forwardMu.Unlock()
		dnsKey, _ := h.dnsContextFor(now, inboundTag, domain)
		if server, upstream, matched, err := scopedFor(now, set, domain, dnsKey); matched {
			if err != nil {
				b.Release()
				if go_errors.Is(err, dns.ErrContextLimitExceeded) || go_errors.Is(err, dns.ErrStaleContext) {
					return h.rejectNonIPQuery(id, qType, domain, writer, dnsmessage.RCodeServerFailure)
				}
				return nil
			}
			if upstream == nil {
				b.Release()
				return nil
			}
			limit := 0
			if srcNetwork != net.Network_TCP && server.Network == net.Network_TCP {
				limit = udpAnswerLimit(ednsSize)
			}
			failClosed := dnsKey.PinEgress() || hasPolicies
			q := scopedQuery{msg: b, domain: domain, qType: qType, id: id, limit: limit, protected: failClosed}
			if !upstream.enqueue(q) {
				if server, upstream, matched, err = scopedFor(now, set, domain, dnsKey); matched && err == nil && upstream != nil {
					if !upstream.enqueue(q) {
						b.Release()
						if failClosed {
							return h.rejectNonIPQuery(id, qType, domain, writer, dnsmessage.RCodeServerFailure)
						}
					}
				} else {
					b.Release()
					if failClosed || go_errors.Is(err, dns.ErrContextLimitExceeded) || go_errors.Is(err, dns.ErrStaleContext) {
						return h.rejectNonIPQuery(id, qType, domain, writer, dnsmessage.RCodeServerFailure)
					}
				}
			}
			return nil
		}
		up, err := sent.of(now, dnsKey, set, dialContext)
		if err != nil {
			b.Release()
			if go_errors.Is(err, dns.ErrContextLimitExceeded) || go_errors.Is(err, dns.ErrStaleContext) {
				return h.rejectNonIPQuery(id, qType, domain, writer, dnsmessage.RCodeServerFailure)
			}
			return err
		}
		limit := 0
		if srcNetwork != net.Network_TCP && up.key.dest.Network == net.Network_TCP {
			limit = udpAnswerLimit(ednsSize)
		}
		failClosed := dnsKey.PinEgress() || hasPolicies
		if !up.noteQueryMeta(id, limit, qType, domain, failClosed) {
			up, err = sent.of(now, dnsKey, set, dialContext)
			if err != nil {
				b.Release()
				if failClosed || go_errors.Is(err, dns.ErrContextLimitExceeded) || go_errors.Is(err, dns.ErrStaleContext) {
					return h.rejectNonIPQuery(id, qType, domain, writer, dnsmessage.RCodeServerFailure)
				}
				return err
			}
			if srcNetwork != net.Network_TCP && up.key.dest.Network == net.Network_TCP {
				limit = udpAnswerLimit(ednsSize)
			} else {
				limit = 0
			}
			if !up.noteQueryMeta(id, limit, qType, domain, failClosed) {
				b.Release()
				if failClosed {
					return h.rejectNonIPQuery(id, qType, domain, writer, dnsmessage.RCodeServerFailure)
				}
				return errors.New("outbound connection closed")
			}
		}
		if err := up.writer.WriteMessage(b); err != nil {
			if failClosed {
				pending := sent.failDrop(up)
				var firstErr error
				for _, pq := range pending {
					if werr := h.rejectNonIPQuery(pq.id, pq.qType, pq.domain, writer, dnsmessage.RCodeServerFailure); werr != nil && firstErr == nil {
						firstErr = werr
					}
				}
				return firstErr
			}
			up.doneQuery(id)
			return err
		}
		return nil
	}
	// systemOrForward asks System DNS b, a query for a name listed for it, off the request loop
	// (Elarni: app/dns/system.go). A usable answer is the reply; without one the query goes on
	// as it would have without the step, with its own question and ID.
	systemOrForward := func(lookup dns.SystemLookup, now context.Context, set *settings, b *buf.Buffer, qType dnsmessage.Type, domain string, id uint16, ednsSize uint16) {
		if reply, ok := lookup.SystemExchange(ctx, domain, b.Bytes()); ok {
			b.Release()
			timer.Update()
			if err := writeSystemReply(writer, reply, srcNetwork != net.Network_TCP, udpAnswerLimit(ednsSize)); err != nil {
				errors.LogInfoInner(ctx, err, "failed to write the System DNS answer for ", domain)
			}
			return
		}
		if ctx.Err() != nil || now.Err() != nil {
			b.Release()
			return
		}
		if err := forward(now, set, b, qType, domain, id, ednsSize); err != nil {
			errors.LogInfoInner(ctx, err, "failed to forward a DNS query for ", domain)
		}
	}

	request := func() error {
		defer timer.SetTimeout(0)
		for {
			b, err := reader.ReadMessage()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}

			timer.Update()

			if h.isOwnLink(ctx) {
				// A query of the core's own DNS that the rules sent here: on, by its own F5 context.
				ownKey, _ := h.dnsContextFor(flow, inboundTag, "")
				up, err := sent.of(flow, ownKey, h.settingsOf(flow), dialContext)
				if err == nil {
					if b.Len() >= 2 {
						up.noteQuery(binary.BigEndian.Uint16(b.Bytes()[:2]))
					}
					err = up.writer.WriteMessage(b)
				} else {
					b.Release()
				}
				if err != nil {
					return err
				}
				continue
			}
			// Elarni: by what is in use now, not by what was when the connection was opened.
			now := h.fresh(flow)
			set := h.settingsOf(now)

			id, qType, domain, ednsSize, ok := parseQuery(b.Bytes())
			if !ok {
				b.Release()
				continue
			}

			action, rCode := set.apply(qType, domain)
			switch action {
			case RuleAction_Drop:
				b.Release()
				errors.LogInfo(ctx, "blocked type ", qType, " query for domain ", domain)
			case RuleAction_Return:
				b.Release()
				errors.LogInfo(ctx, "rejected type ", qType, " query for domain ", domain)
				if err := h.rejectNonIPQuery(id, qType, domain, writer, rCode); err != nil {
					return err
				}
			case RuleAction_Hijack:
				// LookupIP can follow an alias or retry with a different resolver.
				// Validate the original question before its scope can change.
				if (qType == dnsmessage.TypeA || qType == dnsmessage.TypeAAAA) && !singleSystemQuestion(b.Bytes()) {
					b.Release()
					if err := h.rejectNonIPQuery(id, qType, domain, writer, dnsmessage.RCodeFormatError); err != nil {
						return err
					}
					continue
				}
				b.Release()
				if qType != dnsmessage.TypeA && qType != dnsmessage.TypeAAAA {
					errors.LogError(ctx, "can only hijack A/AAAA records")
					if err := h.rejectNonIPQuery(id, qType, domain, writer, rCode); err != nil {
						return err
					}
				} else {
					limit := math.MaxUint16 // TCP carries the whole answer that its length counts
					if srcNetwork != net.Network_TCP {
						limit = udpAnswerLimit(ednsSize)
					}
					go h.answerIPQuery(flow, now, id, qType, domain, inboundTag, asker, writer, timer, limit)
				}
			case RuleAction_Direct:
				dnsKey, _ := h.dnsContextFor(now, inboundTag, domain)
				if !isProtectedDNSKey(dnsKey) {
					if lookup, ok := h.resolver(now).(dns.SystemLookup); ok && lookup.UsesSystemDNS(domain) && singleSystemQuestion(b.Bytes()) {
						go systemOrForward(lookup, now, set, b, qType, domain, id, ednsSize)
						continue
					}
				}
				if err := forward(now, set, b, qType, domain, id, ednsSize); err != nil {
					return err
				}
			default:
				panic("unknown rule action")
			}
		}
	}

	// Elarni: the replies are read for each connection to a resolver apart (upstreams.read); the
	// newest one ends this one with it.
	response := func() error {
		defer timer.SetTimeout(0)
		select {
		case err := <-ended:
			if err == io.EOF {
				return nil
			}
			return err
		case <-ctx.Done():
			return nil
		}
	}

	if err := task.Run(ctx, request, response); err != nil {
		return errors.New("connection ends").Base(err)
	}

	return nil
}

// writeSystemReply writes reply, the answer System DNS gave, to the asker (Elarni). A UDP asker
// takes at most limit bytes: a longer answer goes as its header and question with the truncated
// bit, which sends the asker to TCP, as a resolver over UDP does.
func writeSystemReply(writer dns_proto.MessageWriter, reply []byte, udp bool, limit int) error {
	if udp && len(reply) > limit {
		truncated, ok := truncateUDPResponse(reply)
		if !ok {
			return errors.New("System DNS answer cannot be truncated")
		}
		return writer.WriteMessage(truncated)
	}
	if len(reply) > buf.Size {
		if w, ok := writer.(interface{ WriteMultiMessage(buf.MultiBuffer) error }); ok {
			return w.WriteMultiMessage(buf.MergeBytes(nil, reply))
		}
		return errors.New("DNS response message too large")
	}
	b := buf.New()
	if _, err := b.Write(reply); err != nil {
		b.Release()
		return err
	}
	return writer.WriteMessage(b)
}

// Elarni: what is asked about a lookup that failed, see OnFailedLookup.
var failedLookup atomic.Pointer[func(asked time.Time) bool]

// OnFailedLookup sets what a lookup that failed is put to before its answer: whether the traffic
// moved to another server since the lookup was asked, which makes it worth one more try. It may
// wait for that. The core's failover sets it while it runs; the returned function takes it off
// again, unless another one took its place.
func OnFailedLookup(moved func(asked time.Time) bool) (forget func()) {
	entry := &moved
	failedLookup.Store(entry)
	return func() { failedLookup.CompareAndSwap(entry, nil) }
}

// RetryFailedLookup is what OnFailedLookup set, asked; false with nothing set.
func RetryFailedLookup(asked time.Time) bool {
	moved := failedLookup.Load()
	return moved != nil && (*moved)(asked)
}

// handleIPQuery answers an A or AAAA query in at most limit bytes; 0 leaves the answer whole.
// asker is who sent it, the zero value when that is not known.
func (h *Handler) handleIPQuery(id uint16, qType dnsmessage.Type, domain string, inboundTag string, asker dnsAsker, writer dns_proto.MessageWriter, timer *signal.ActivityTimer, limit int) {
	ctx := context.Background()
	h.answerIPQuery(ctx, ctx, id, qType, domain, inboundTag, asker, writer, timer, limit)
}

// answerIPQuery is handleIPQuery for a query on the connection of flow that came under now
// (Elarni: rule_sets.go). The whole lookup is made by the DNS and the settings of now.
func (h *Handler) answerIPQuery(flow, now context.Context, id uint16, qType dnsmessage.Type, domain string, inboundTag string, asker dnsAsker, writer dns_proto.MessageWriter, timer *signal.ActivityTimer, limit int) {
	var ips []net.IP
	var ttl uint32
	var err error

	lookup := func() {
		client, set := h.resolver(now), h.settingsOf(now)
		dnsKey, useCtx := h.dnsContextFor(now, inboundTag, domain)
		runLookup := func(opt dns.IPOption) ([]net.IP, uint32, error) {
			if useCtx {
				if cc, ok := client.(dns.ContextClient); ok {
					qctx := routing.ContextWithDNSContext(now, dnsKey)
					if !dnsKey.Owner.IsZero() {
						qctx = routing.ContextWithFlowOwner(qctx, dnsKey.Owner)
					}
					return cc.LookupIPContext(qctx, domain, opt)
				}
			}
			return client.LookupIP(domain, opt)
		}
		memberPref := h.memberIPStrategy(dnsKey.Member)
		switch qType {
		case dnsmessage.TypeA:
			ips, ttl, err = runLookup(dns.IPOption{
				IPv4Enable: true,
				IPv6Enable: false,
				FakeEnable: true,
			})
		case dnsmessage.TypeAAAA:
			if (memberPref == internet.DomainStrategy_FORCE_IP4 || memberPref == internet.DomainStrategy_USE_IP4) && !fromHosts(client, domain) {
				ips, ttl, err = nil, 0, dns.ErrEmptyResponse
				return
			}
			ips, ttl, err = runLookup(dns.IPOption{
				IPv4Enable: false,
				IPv6Enable: true,
				FakeEnable: true,
			})
			// The static hosts are what the user or the provider set on purpose: they stay as written.
			// Members with explicit IPv6 preference keep AAAA answers without checkIPv6 stripping.
			if set.checkIPv6 && !fromHosts(client, domain) &&
				memberPref != internet.DomainStrategy_FORCE_IP6 && memberPref != internet.DomainStrategy_USE_IP6 {
				ips = h.checkIPv6(now, inboundTag, domain, ips, asker, dnsKey)
			}
		}
	}
	// A lookup that failed, not one that was answered with an rcode or with nothing.
	failed := func() bool {
		return dns.RCodeFromError(err) == 0 && len(ips) == 0 && err != nil && !go_errors.Is(err, dns.ErrEmptyResponse)
	}
	asked := time.Now()
	lookup()
	// Elarni: a lookup fails while the server in use is failing, seconds before the failover moves the
	// traffic. Its SERVFAIL would be the last word on the name for as long as the asker keeps a failed
	// answer, about a minute on macOS, after everything else works again: once the traffic moved, the
	// lookup is made once more, through the server that works. Admission/stale failures fail closed
	// immediately without waiting for global Recovery failover.
	if failed() && !go_errors.Is(err, dns.ErrContextLimitExceeded) && !go_errors.Is(err, dns.ErrStaleContext) && RetryFailedLookup(asked) {
		// The move may have been to a server with another DNS: the lookup made again is a new one,
		// by what is in use now.
		now = h.fresh(flow)
		lookup()
	}

	rCode := dns.RCodeFromError(err)
	if failed() {
		// Elarni: answer a failed lookup (timeout, no server) so the app's stub fails over now instead of waiting out its own timeout.
		errors.LogInfoInner(context.Background(), err, "ip query")
		rCode = uint16(dnsmessage.RCodeServerFailure)
	}

	b := buf.New()
	rawBytes := b.Extend(buf.Size)
	// pack builds the answer into rawBytes with at most the given number of addresses, in order,
	// and returns how many it took.
	pack := func(records int) (msg []byte, packed int, err error) {
		builder := dnsmessage.NewBuilder(rawBytes[:0], dnsmessage.Header{
			ID:                 id,
			RCode:              dnsmessage.RCode(rCode),
			RecursionAvailable: true,
			RecursionDesired:   true,
			Response:           true,
			Authoritative:      true,
		})
		builder.EnableCompression()
		common.Must(builder.StartQuestions())
		common.Must(builder.Question(dnsmessage.Question{
			Name:  dnsmessage.MustNewName(domain),
			Class: dnsmessage.ClassINET,
			Type:  qType,
		}))
		common.Must(builder.StartAnswers())

		rHeader := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(domain), Class: dnsmessage.ClassINET, TTL: ttl}
		for _, ip := range ips {
			if packed == records {
				break
			}
			switch qType {
			case dnsmessage.TypeA:
				ip = ip.To4()
				if len(ip) != net.IPv4len {
					continue
				}
				var r dnsmessage.AResource
				copy(r.A[:], ip)
				common.Must(builder.AResource(rHeader, r))
			case dnsmessage.TypeAAAA:
				ip = ip.To16()
				if len(ip) != net.IPv6len {
					continue
				}
				var r dnsmessage.AAAAResource
				copy(r.AAAA[:], ip)
				common.Must(builder.AAAAResource(rHeader, r))
			}
			packed++
		}
		msg, err = builder.Finish()
		return
	}
	msgBytes, packed, err := pack(len(ips))
	// Elarni: a UDP asker takes no more than limit bytes, so the answer keeps the addresses that fit.
	// No truncated bit: the shorter answer is complete and usable, and the bit would only send the
	// asker to TCP for nothing.
	if err == nil && limit > 0 && len(msgBytes) > limit && packed > 0 {
		full := len(msgBytes)
		empty, _, _ := pack(0)
		// Every record has the same size: the name is a pointer to the question's.
		fit := max((limit-len(empty))/((full-len(empty))/packed), 0)
		for msgBytes, _, err = pack(fit); err == nil && len(msgBytes) > limit && fit > 0; {
			fit--
			msgBytes, _, err = pack(fit)
		}
		errors.LogDebug(context.Background(), "DNS answer for ", domain, " keeps ", fit, " of ", packed, " addresses within ", limit, " bytes")
	}
	if err != nil {
		errors.LogInfoInner(context.Background(), err, "pack message")
		b.Release()
		timer.SetTimeout(0)
		return
	}
	if len(msgBytes) > buf.Size {
		b.Release()
		// Elarni: a TCP answer is one message in as many buffers as it takes; a UDP one never gets here.
		if w, ok := writer.(interface{ WriteMultiMessage(buf.MultiBuffer) error }); ok {
			if err := w.WriteMultiMessage(buf.MergeBytes(nil, msgBytes)); err != nil {
				errors.LogInfoInner(context.Background(), err, "write IP answer")
				timer.SetTimeout(0)
			}
			return
		}
		timer.SetTimeout(0)
		errors.LogError(context.Background(), "DNS response message too large")
		return
	}
	b.Resize(0, int32(len(msgBytes)))

	if err := writer.WriteMessage(b); err != nil {
		errors.LogInfoInner(context.Background(), err, "write IP answer")
		timer.SetTimeout(0)
	}
}

func (h *Handler) rejectNonIPQuery(id uint16, qType dnsmessage.Type, domain string, writer dns_proto.MessageWriter, rCode dnsmessage.RCode) error {
	domainT := strings.TrimSuffix(domain, ".")
	if domainT == "" {
		return errors.New("empty domain name")
	}
	b := buf.New()
	rawBytes := b.Extend(buf.Size)
	builder := dnsmessage.NewBuilder(rawBytes[:0], dnsmessage.Header{
		ID:                 id,
		RCode:              rCode,
		RecursionAvailable: true,
		RecursionDesired:   true,
		Response:           true,
		Authoritative:      true,
	})
	builder.EnableCompression()
	common.Must(builder.StartQuestions())
	err := builder.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(domain),
		Class: dnsmessage.ClassINET,
		Type:  qType,
	})
	if err != nil {
		errors.LogInfo(context.Background(), "unexpected domain ", domain, " when building reject message: ", err)
		b.Release()
		return err
	}

	msgBytes, err := builder.Finish()
	if err != nil {
		errors.LogInfoInner(context.Background(), err, "pack reject message")
		b.Release()
		return err
	}
	b.Resize(0, int32(len(msgBytes)))

	if err := writer.WriteMessage(b); err != nil {
		errors.LogInfoInner(context.Background(), err, "write reject answer")
		return err
	}
	return nil
}

// upstreamMessages returns the reader and the writer of DNS messages over conn, to an upstream
// reached over network.
func upstreamMessages(conn *outboundConn, network net.Network) (dns_proto.MessageReader, dns_proto.MessageWriter) {
	if network == net.Network_TCP {
		return dns_proto.NewTCPReader(buf.NewReader(conn)), &dns_proto.TCPWriter{Writer: buf.NewWriter(conn)}
	}
	return &dns_proto.UDPReader{Reader: buf.NewPacketReader(conn)}, &dns_proto.UDPWriter{Writer: buf.NewWriter(conn)}
}

// maxScopedUpstreams is how many upstreams a link keeps open besides its default one (Elarni);
// opening another evicts the least-recently-used scoped upstream rather than falling back to the
// default resolver.
const maxScopedUpstreams = 4

// scopedSendQueueSize is how many queries wait for a scoped upstream's writer before newer ones
// are dropped so a stalled dial never stalls the request loop.
const scopedSendQueueSize = 64

type scopedQuery struct {
	msg       *buf.Buffer
	domain    string
	qType     dnsmessage.Type
	id        uint16
	limit     int
	protected bool
}

func isProtectedDNSKey(key routing.DNSContextKey) bool {
	return key.PinEgress() ||
		key.Owner.Role == routing.FlowOwnerPolicyGroup ||
		key.Owner.Role == routing.FlowOwnerFixed
}

func (h *Handler) memberIPStrategy(member string) internet.DomainStrategy {
	if member == "" || h.handlers == nil {
		return internet.DomainStrategy_AS_IS
	}
	handler := h.handlers.GetHandler(member)
	if provider, ok := handler.(interface {
		PreferredIPStrategy() internet.DomainStrategy
	}); ok {
		return provider.PreferredIPStrategy()
	}
	return internet.DomainStrategy_AS_IS
}

// scopedQueryTimeout expires unanswered scoped DNS query IDs so a dropped UDP answer never
// pins an upstream as permanently busy; scopedRetireTimeout bounds how long an evicted active
// upstream stays open to finish draining in-flight answers.
var (
	scopedQueryTimeout  = 5 * time.Second
	scopedRetireTimeout = 5 * time.Second
	scopedNow           = time.Now
)

// scopedUpstream carries a link's queries for the names that the DNS client's domain rules give a
// server other than the default upstream's (Elarni).
type scopedUpstream struct {
	conn        *outboundConn
	reader      dns_proto.MessageReader
	writer      dns_proto.MessageWriter
	cancel      context.CancelFunc
	mu          sync.Mutex
	closed      bool
	retired     bool
	retireTimer *retireTimerHandle
	onClose     func()
	send        chan scopedQuery
	limits      map[uint16]int
	pending     map[uint16]pendingQuery
	failedIDs   map[uint16]struct{}
}

func (u *scopedUpstream) prunePendingLocked(now time.Time) {
	for id, q := range u.pending {
		if !now.Before(q.expires) {
			delete(u.pending, id)
			delete(u.limits, id)
		}
	}
}

// completeQuery atomically claims response delivery for id, removing it from pending and
// returning its UDP EDNS0 limit (default 512). It returns deliver=false if failClose already
// claimed id to synthesize a SERVFAIL, ensuring mutually exclusive single-reply ownership.
func (u *scopedUpstream) completeQuery(id uint16) (int, bool) {
	u.mu.Lock()
	limit := 512
	if l, ok := u.limits[id]; ok {
		limit = l
		delete(u.limits, id)
	}
	delete(u.pending, id)
	// Retain failedIDs entries for the lifetime of the closed upstream so multiple buffered
	// late frames for a failed protected query ID are all discarded rather than forwarded.
	_, alreadyFailed := u.failedIDs[id]
	u.prunePendingLocked(scopedNow())
	shouldClose := u.retired && !u.closed && len(u.pending) == 0 && len(u.send) == 0
	u.mu.Unlock()
	if shouldClose {
		u.close()
	}
	return limit, !alreadyFailed
}

func (u *scopedUpstream) doneQuery(id uint16) {
	_, _ = u.completeQuery(id)
}

func (u *scopedUpstream) idle() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.prunePendingLocked(scopedNow())
	return len(u.pending) == 0 && len(u.send) == 0
}

func (u *scopedUpstream) enqueue(q scopedQuery) bool {
	u.mu.Lock()
	if u.closed || u.retired {
		u.mu.Unlock()
		return false
	}
	now := scopedNow()
	u.prunePendingLocked(now)
	if u.pending == nil {
		u.pending = map[uint16]pendingQuery{}
	}
	if len(u.pending) >= 256 {
		for id := range u.pending {
			delete(u.pending, id)
			delete(u.limits, id)
			if len(u.pending) < 256 {
				break
			}
		}
	}
	// Record the pending query before sending into u.send so sendLoop/pump cannot finish
	// and call doneQuery before enqueue registers it.
	u.pending[q.id] = pendingQuery{
		id:        q.id,
		qType:     q.qType,
		domain:    q.domain,
		protected: q.protected,
		expires:   now.Add(scopedQueryTimeout),
	}
	if q.limit > 0 {
		if u.limits == nil || len(u.limits) >= 256 {
			u.limits = map[uint16]int{}
		}
		u.limits[q.id] = q.limit
	}
	select {
	case u.send <- q:
		u.mu.Unlock()
		return true
	default:
		delete(u.pending, q.id)
		delete(u.limits, q.id)
		u.mu.Unlock()
		q.msg.Release()
		return true
	}
}

func (u *scopedUpstream) takeLimit(id uint16) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	if limit, ok := u.limits[id]; ok {
		delete(u.limits, id)
		return limit
	}
	return 512
}

// retire stops accepting new queries on u and closes it immediately if idle, or once its
// in-flight queries finish draining or grace elapses.
func (u *scopedUpstream) retire(grace time.Duration) {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	u.retired = true
	u.prunePendingLocked(scopedNow())
	if len(u.pending) == 0 && len(u.send) == 0 {
		u.mu.Unlock()
		u.close()
		return
	}
	if u.retireTimer == nil {
		u.retireTimer = newRetireTimer(grace, u.close)
	}
	u.mu.Unlock()
}

func (u *scopedUpstream) close() {
	u.closeInternal(false)
}

func (u *scopedUpstream) failClose() []pendingQuery {
	return u.closeInternal(true)
}

func (u *scopedUpstream) closeInternal(collectProtected bool) []pendingQuery {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return nil
	}
	u.closed = true
	u.retired = true
	var pending []pendingQuery
	if collectProtected && len(u.pending) > 0 {
		u.prunePendingLocked(scopedNow())
		for _, q := range u.pending {
			if q.protected && q.domain != "" {
				pending = append(pending, q)
				if u.failedIDs == nil {
					u.failedIDs = make(map[uint16]struct{}, len(u.pending))
				}
				u.failedIDs[q.id] = struct{}{}
			}
		}
	}
	retireTimer := u.retireTimer
	u.retireTimer = nil
	onClose := u.onClose
	u.onClose = nil
	u.pending = nil
	u.limits = nil
	cancel := u.cancel
	close(u.send)
	u.mu.Unlock()
	retireTimer.cancel()
	if cancel != nil {
		cancel()
	}
	u.conn.Close()
	if onClose != nil {
		onClose()
	}
	return pending
}

// truncateUDPResponse builds a truncated (TC=1) header+question response from an oversized TCP
// DNS answer so a UDP asker retries over TCP instead of dropping the oversized datagram.
func truncateUDPResponse(raw []byte) (*buf.Buffer, bool) {
	var parser dnsmessage.Parser
	header, err := parser.Start(raw)
	if err != nil {
		return nil, false
	}
	questions, err := parser.AllQuestions()
	if err != nil {
		return nil, false
	}
	header.Truncated = true
	b := buf.New()
	rawBytes := b.Extend(buf.Size)
	builder := dnsmessage.NewBuilder(rawBytes[:0], header)
	builder.EnableCompression()
	if err := builder.StartQuestions(); err != nil {
		b.Release()
		return nil, false
	}
	for _, q := range questions {
		if err := builder.Question(q); err != nil {
			b.Release()
			return nil, false
		}
	}
	msgBytes, err := builder.Finish()
	if err != nil {
		b.Release()
		return nil, false
	}
	b.Resize(0, int32(len(msgBytes)))
	return b, true
}

type scopedKey struct {
	pinned any
	server net.Destination
}

// scopedUpstreams are the scoped upstreams of a link keyed by compact F5 DNSContextKey and
// server: its request loop adds them, and the answer pump of each drops it when it ends.
type scopedUpstreams struct {
	limit         int
	access        sync.Mutex
	byServer      map[scopedKey]*scopedUpstream
	order         []scopedKey
	retired       map[*scopedUpstream]struct{}
	retiredOrder  []*scopedUpstream
	hasRuleSet    bool
	latestRuleSet string
	latestRecSeq  uint64
	closed        bool
}

func (s *scopedUpstreams) effectiveLimitLocked() int {
	if s.limit > 0 {
		return s.limit
	}
	return maxScopedUpstreams
}

func (s *scopedUpstreams) forgetRetired(u *scopedUpstream) {
	s.access.Lock()
	delete(s.retired, u)
	s.retiredOrder = slices.DeleteFunc(s.retiredOrder, func(other *scopedUpstream) bool { return other == u })
	s.access.Unlock()
}

func (s *scopedUpstreams) touchLocked(key scopedKey) {
	for i, k := range s.order {
		if k == key {
			copy(s.order[i:], s.order[i+1:])
			s.order[len(s.order)-1] = key
			return
		}
	}
	s.order = append(s.order, key)
}

func (s *scopedUpstreams) removeOrderLocked(key scopedKey) {
	for i, k := range s.order {
		if k == key {
			s.order = append(s.order[:i], s.order[i+1:]...)
			return
		}
	}
}

func (s *scopedUpstreams) retireKeyLocked(victimKey scopedKey, toRetire *[]*scopedUpstream) {
	evicted := s.byServer[victimKey]
	delete(s.byServer, victimKey)
	s.removeOrderLocked(victimKey)
	if evicted != nil {
		if s.retired == nil {
			s.retired = map[*scopedUpstream]struct{}{}
		}
		if _, already := s.retired[evicted]; !already {
			s.retired[evicted] = struct{}{}
			s.retiredOrder = append(s.retiredOrder, evicted)
		}
		*toRetire = append(*toRetire, evicted)
	}
}

func (s *scopedUpstreams) trimRetiringLocked() []*scopedUpstream {
	var forceClose []*scopedUpstream
	for len(s.retiredOrder) > maxRetiringUpstreams {
		victim := s.retiredOrder[0]
		s.retiredOrder = s.retiredOrder[1:]
		delete(s.retired, victim)
		forceClose = append(forceClose, victim)
	}
	return forceClose
}

// pickEvictionVictimLocked chooses the best scoped upstream to evict from s.order (LRU order):
// prefer stale-pin idle entries, then any stale-pin entry, then an idle current-pin entry, and
// finally the least-recently-used current-pin entry.
func (s *scopedUpstreams) pickEvictionVictimLocked(currentPin any) int {
	staleAny := -1
	idleCurrent := -1
	for i, k := range s.order {
		u := s.byServer[k]
		idle := u == nil || u.idle()
		if k.pinned != currentPin {
			if idle {
				return i
			}
			if staleAny < 0 {
				staleAny = i
			}
		} else if idle && idleCurrent < 0 {
			idleCurrent = i
		}
	}
	if staleAny >= 0 {
		return staleAny
	}
	if idleCurrent >= 0 {
		return idleCurrent
	}
	return 0
}

// pickSameOwnerVictimLocked chooses an eviction victim belonging to ownerSlot alone (preferring
// idle entries first), returning -1 when all active entries belong to other distinct owners.
func (s *scopedUpstreams) pickSameOwnerVictimLocked(ownerSlot routing.DNSOwnerSlot) int {
	busySameOwner := -1
	for i, k := range s.order {
		ctxKey, ok := k.pinned.(routing.DNSContextKey)
		if !ok || upstreamSlotOf(ctxKey) != ownerSlot {
			continue
		}
		u := s.byServer[k]
		if u == nil || u.idle() {
			return i
		}
		if busySameOwner < 0 {
			busySameOwner = i
		}
	}
	return busySameOwner
}

// get returns the upstream for key, made with create when there is none yet.
func (s *scopedUpstreams) get(key scopedKey, create func() *scopedUpstream) (u *scopedUpstream, made bool) {
	u, made, _ = s.getWithError(key, 0, create)
	return u, made
}

// getWithError returns the upstream for key, superseding prior generations in the same F5 owner
// slot (including departed rule-set views) and failing closed with dns.ErrContextLimitExceeded
// when the pool is full of other distinct active owners in the current rule set.
func (s *scopedUpstreams) getWithError(key scopedKey, recSeq uint64, create func() *scopedUpstream) (u *scopedUpstream, made bool, err error) {
	s.access.Lock()
	if s.closed {
		s.access.Unlock()
		return nil, false, nil
	}
	if incomingCtx, isF5 := key.pinned.(routing.DNSContextKey); isF5 {
		if s.hasRuleSet && recSeq < s.latestRecSeq && incomingCtx.RuleSet != s.latestRuleSet {
			s.access.Unlock()
			return nil, false, dns.ErrStaleContext
		}
	}
	if existing := s.byServer[key]; existing != nil {
		if incomingCtx, isF5 := key.pinned.(routing.DNSContextKey); isF5 {
			if !s.hasRuleSet || recSeq > s.latestRecSeq {
				s.hasRuleSet = true
				s.latestRuleSet = incomingCtx.RuleSet
				s.latestRecSeq = recSeq
			}
		}
		s.touchLocked(key)
		s.access.Unlock()
		return existing, false, nil
	}

	limit := s.effectiveLimitLocked()
	var toRetire []*scopedUpstream

	if incomingCtx, isF5 := key.pinned.(routing.DNSContextKey); isF5 {
		slot := upstreamSlotOf(incomingCtx)
		// Check staleness before retiring anything so a stale request never mutates active state.
		for existingKey := range s.byServer {
			existingCtx, ok := existingKey.pinned.(routing.DNSContextKey)
			if ok && upstreamSlotOf(existingCtx) == slot && isStaleDNSContextKey(incomingCtx, existingCtx) {
				s.access.Unlock()
				return nil, false, dns.ErrStaleContext
			}
		}
		ruleSetChanged := s.hasRuleSet && recSeq > s.latestRecSeq && incomingCtx.RuleSet != s.latestRuleSet
		for existingKey := range s.byServer {
			existingCtx, ok := existingKey.pinned.(routing.DNSContextKey)
			if !ok {
				continue
			}
			if existingCtx.NetworkGeneration < incomingCtx.NetworkGeneration || (ruleSetChanged && existingCtx.RuleSet != incomingCtx.RuleSet) {
				s.retireKeyLocked(existingKey, &toRetire)
				continue
			}
			if upstreamSlotOf(existingCtx) == slot && existingCtx != incomingCtx {
				s.retireKeyLocked(existingKey, &toRetire)
			}
		}
		if !s.hasRuleSet || recSeq > s.latestRecSeq {
			s.hasRuleSet = true
			s.latestRuleSet = incomingCtx.RuleSet
			s.latestRecSeq = recSeq
		}
		if len(s.byServer) >= limit && len(s.order) > 0 {
			victimIdx := s.pickSameOwnerVictimLocked(slot)
			if victimIdx < 0 {
				forceClose := s.trimRetiringLocked()
				s.access.Unlock()
				for _, old := range forceClose {
					old.close()
				}
				for _, evicted := range toRetire {
					evicted.retire(scopedRetireTimeout)
				}
				return nil, false, dns.ErrContextLimitExceeded
			}
			s.retireKeyLocked(s.order[victimIdx], &toRetire)
		}
	} else if len(s.byServer) >= limit && len(s.order) > 0 {
		victimIdx := s.pickEvictionVictimLocked(key.pinned)
		s.retireKeyLocked(s.order[victimIdx], &toRetire)
	}

	if s.byServer == nil {
		s.byServer = map[scopedKey]*scopedUpstream{}
	}
	u = create()
	u.onClose = func() { s.forgetRetired(u) }
	s.byServer[key] = u
	s.order = append(s.order, key)
	forceClose := s.trimRetiringLocked()
	s.access.Unlock()
	for _, old := range forceClose {
		old.close()
	}
	for _, evicted := range toRetire {
		evicted.retire(scopedRetireTimeout)
	}
	return u, true, nil
}

// drop removes u, the upstream for key, unless another has taken its place, and closes it.
func (s *scopedUpstreams) drop(key scopedKey, u *scopedUpstream) {
	s.detach(key, u)
	u.close()
}

// failDrop removes u, closes it, and returns any still-pending protected queries once so callers
// can synthesize controlled SERVFAIL replies without duplicates.
func (s *scopedUpstreams) failDrop(key scopedKey, u *scopedUpstream) []pendingQuery {
	s.detach(key, u)
	return u.failClose()
}

func (s *scopedUpstreams) detach(key scopedKey, u *scopedUpstream) {
	s.access.Lock()
	if s.byServer[key] == u {
		delete(s.byServer, key)
		s.removeOrderLocked(key)
	}
	delete(s.retired, u)
	s.retiredOrder = slices.DeleteFunc(s.retiredOrder, func(other *scopedUpstream) bool { return other == u })
	s.access.Unlock()
}

// closeAll closes every active and retiring upstream, and get makes no more.
func (s *scopedUpstreams) closeAll() {
	s.access.Lock()
	all := s.byServer
	retiring := s.retired
	s.byServer, s.order, s.retired, s.retiredOrder, s.closed = nil, nil, nil, nil, true
	s.access.Unlock()
	for _, u := range all {
		u.close()
	}
	for u := range retiring {
		u.close()
	}
}

type outboundConn struct {
	access sync.Mutex
	dialer func() (stat.Connection, error)

	conn      net.Conn
	connReady chan struct{}
	closed    bool
}

func (c *outboundConn) dial() error {
	conn, err := c.dialer()
	if err != nil {
		return err
	}
	c.conn = conn
	c.connReady <- struct{}{}
	return nil
}

func (c *outboundConn) Write(b []byte) (int, error) {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return 0, errors.New("outbound connection closed")
	}

	if c.conn == nil {
		if err := c.dial(); err != nil {
			c.access.Unlock()
			errors.LogWarningInner(context.Background(), err, "failed to dial outbound connection")
			return 0, err
		}
	}

	c.access.Unlock()

	return c.conn.Write(b)
}

func (c *outboundConn) Read(b []byte) (int, error) {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return 0, io.EOF
	}

	if c.conn == nil {
		c.access.Unlock()
		_, open := <-c.connReady
		if !open {
			return 0, io.EOF
		}
		return c.conn.Read(b)
	}
	c.access.Unlock()
	return c.conn.Read(b)
}

func (c *outboundConn) Close() error {
	c.access.Lock()
	// Elarni: closed once by its reader and once more with the app's connection.
	if c.closed {
		c.access.Unlock()
		return nil
	}
	c.closed = true
	close(c.connReady)
	if c.conn != nil {
		c.conn.Close()
	}
	c.access.Unlock()
	return nil
}
