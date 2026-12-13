package dns

import (
	"context"
	"encoding/binary"
	go_errors "errors"
	"io"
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
				h.pinner, _ = router.(routing.Pinner)
				h.newIPv6 = func() *ipv6Check {
					return newIPv6Check(dialThrough(instance), routeThrough(router, handlers), ownRouteThrough(router, handlers, net.FindProcess), publicIPv6Services())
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
	domains geodata.DomainMatcher
	rCode   dnsmessage.RCode
}

func (r *DNSRule) matchQType(qType uint16) bool {
	if len(r.qTypes) == 0 {
		return true
	}
	for _, t := range r.qTypes {
		if t == qType {
			return true
		}
	}
	return false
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
	pinner       routing.Pinner
	setsMu       sync.Mutex
	sets         map[string]*settings
	newIPv6      func() *ipv6Check
	ownSkipsIPv6 bool
	// the last move a query's AAAA answer was checked under
	checkedMove atomic.Uint64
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
		asker = dnsAsker{tag: origin, source: inbound.Source, network: srcNetwork, server: server}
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
	// Elarni: the connections to the resolvers queries are sent on to, one for each state of the
	// tunnel such a query came under (rule_sets.go).
	ended := make(chan error, 1)
	sent := &upstreams{target: ob.Target, dialer: d, ended: func(err error) {
		select {
		case ended <- err:
		default:
		}
	}}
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
	scoped := &scopedUpstreams{}
	defer scoped.closeAll()
	// A dial through a dialer proxy is dispatched on a goroutine of its own, which writes its detour
	// into the context's access message and appends to the context's outbounds. A scoped dial may run
	// beside the default upstream's, so it gets its own copy of the message as it is here, before any
	// dial, and outbounds that an append copies.
	var accessMessage *log.AccessMessage
	if message := log.AccessMessageFromContext(ctx); message != nil {
		snapshot := *message
		accessMessage = &snapshot
	}
	scopedDialContext := func(now context.Context) context.Context {
		dialCtx := ctx
		if pinned := routing.PinnedFromContext(now); pinned != nil {
			dialCtx = routing.ContextWithPinned(dialCtx, pinned)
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
				// The writer released q.msg. The link goes on, and the next query for server dials again.
				u.doneQuery(q.id)
				errors.LogInfoInner(ctx, err, "failed to forward a DNS query for ", q.domain, " to ", key.server)
				scoped.drop(key, u)
				for rest := range u.send {
					u.doneQuery(rest.id)
					rest.msg.Release()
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
				return
			}
			var respID uint16
			hasID := b.Len() >= 2
			if hasID {
				respID = binary.BigEndian.Uint16(b.Bytes()[:2])
			}
			timer.Update()
			if truncateForUDP {
				limit := 512
				if hasID {
					limit = u.takeLimit(respID)
				}
				if int(b.Len()) > limit {
					truncated, ok := truncateUDPResponse(b.Bytes())
					b.Release()
					if !ok {
						if hasID {
							u.doneQuery(respID)
						}
						continue
					}
					b = truncated
				}
			}
			if err := writer.WriteMessage(b); err != nil {
				return
			}
			if hasID {
				u.doneQuery(respID)
			}
		}
	}
	// scopedFor returns the upstream for a query for domain, its server, and whether domain matched
	// a scoped resolver distinct from the default upstream. When matched is true, the caller must
	// never fall back to the default upstream even if the scoped pool has closed.
	scopedFor := func(now context.Context, set *settings, domain string) (net.Destination, *scopedUpstream, bool) {
		lookup, ok := h.resolver(now).(dns.ServerLookup)
		if !ok {
			return net.Destination{}, nil, false
		}
		server, ok := lookup.ServerFor(domain)
		if !ok {
			return net.Destination{}, nil, false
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
			return net.Destination{}, nil, false
		}
		key := scopedKey{pinned: routing.PinnedFromContext(now), server: server}
		u, made := scoped.get(key, func() *scopedUpstream {
			upstream := &scopedUpstream{
				conn: &outboundConn{
					dialer: func() (stat.Connection, error) {
						return d.Dial(scopedDialContext(now), server)
					},
					connReady: make(chan struct{}, 1),
				},
				send: make(chan scopedQuery, scopedSendQueueSize),
			}
			upstream.reader, upstream.writer = upstreamMessages(upstream.conn, server.Network)
			return upstream
		})
		if made {
			errors.LogInfo(ctx, "handling DNS traffic for ", domain, " to ", server)
			go sendLoop(key, u)
			go pump(key, u)
		}
		return server, u, true
	}

	// forward sends b, a query for domain that the rules let through, on to its resolver: the
	// scoped one its domain rules name, or the default upstream. forwardMu keeps the request loop
	// and a query System DNS did not answer (systemOrForward) from writing to one at once.
	var forwardMu sync.Mutex
	forward := func(now context.Context, set *settings, b *buf.Buffer, domain string, id uint16, ednsSize uint16) error {
		forwardMu.Lock()
		defer forwardMu.Unlock()
		if server, upstream, matched := scopedFor(now, set, domain); matched {
			if upstream == nil {
				b.Release()
				return nil
			}
			limit := 0
			if srcNetwork != net.Network_TCP && server.Network == net.Network_TCP {
				limit = udpAnswerLimit(ednsSize)
			}
			q := scopedQuery{msg: b, domain: domain, id: id, limit: limit}
			if !upstream.enqueue(q) {
				if server, upstream, matched = scopedFor(now, set, domain); matched && upstream != nil {
					if !upstream.enqueue(q) {
						b.Release()
					}
				} else {
					b.Release()
				}
			}
			return nil
		}
		up, err := sent.of(now, set)
		if err == nil {
			err = up.writer.WriteMessage(b)
		}
		return err
	}
	// systemOrForward asks System DNS b, a query for a name listed for it, off the request loop
	// (Elarni: app/dns/system.go). A usable answer is the reply; without one the query goes on
	// as it would have without the step, with its own question and ID.
	systemOrForward := func(lookup dns.SystemLookup, now context.Context, set *settings, b *buf.Buffer, domain string, id uint16, ednsSize uint16) {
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
		if err := forward(now, set, b, domain, id, ednsSize); err != nil {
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
				// A query of the core's own DNS that the rules sent here: on, by its own rule set.
				up, err := sent.of(flow, h.settingsOf(flow))
				if err == nil {
					err = up.writer.WriteMessage(b)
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
				// LookupIP reconstructs a single IN query. Check the original
				// packet before it can become a scoped network lookup.
				if lookup, ok := h.resolver(now).(dns.SystemLookup); ok && lookup.UsesSystemDNS(domain) && !singleSystemQuestion(b.Bytes()) {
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
				if lookup, ok := h.resolver(now).(dns.SystemLookup); ok && lookup.UsesSystemDNS(domain) && singleSystemQuestion(b.Bytes()) {
					go systemOrForward(lookup, now, set, b, domain, id, ednsSize)
					continue
				}
				if err := forward(now, set, b, domain, id, ednsSize); err != nil {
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
		switch qType {
		case dnsmessage.TypeA:
			ips, ttl, err = client.LookupIP(domain, dns.IPOption{
				IPv4Enable: true,
				IPv6Enable: false,
				FakeEnable: true,
			})
		case dnsmessage.TypeAAAA:
			ips, ttl, err = client.LookupIP(domain, dns.IPOption{
				IPv4Enable: false,
				IPv6Enable: true,
				FakeEnable: true,
			})
			// The static hosts are what the user or the provider set on purpose: they stay as written.
			if set.checkIPv6 && !fromHosts(client, domain) {
				h.checkedUnder(now)
				ips = h.ipv6.reachable(inboundTag, domain, ips, asker)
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
	// lookup is made once more, through the server that works.
	if failed() && RetryFailedLookup(asked) {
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
	msg    *buf.Buffer
	domain string
	id     uint16
	limit  int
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
	mu          sync.Mutex
	closed      bool
	retired     bool
	retireTimer *time.Timer
	onClose     func()
	send        chan scopedQuery
	limits      map[uint16]int
	pending     map[uint16]time.Time
}

func (u *scopedUpstream) prunePendingLocked(now time.Time) {
	for id, expires := range u.pending {
		if !now.Before(expires) {
			delete(u.pending, id)
			delete(u.limits, id)
		}
	}
}

func (u *scopedUpstream) doneQuery(id uint16) {
	u.mu.Lock()
	delete(u.pending, id)
	u.prunePendingLocked(scopedNow())
	shouldClose := u.retired && !u.closed && len(u.pending) == 0 && len(u.send) == 0
	u.mu.Unlock()
	if shouldClose {
		u.close()
	}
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
		u.pending = map[uint16]time.Time{}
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
	// Record the pending ID before sending into u.send so sendLoop/pump cannot finish
	// and call doneQuery before enqueue registers it.
	u.pending[q.id] = now.Add(scopedQueryTimeout)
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
		u.retireTimer = time.AfterFunc(grace, u.close)
	}
	u.mu.Unlock()
}

func (u *scopedUpstream) close() {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	u.closed = true
	u.retired = true
	if u.retireTimer != nil {
		u.retireTimer.Stop()
		u.retireTimer = nil
	}
	onClose := u.onClose
	u.onClose = nil
	u.pending = nil
	u.limits = nil
	close(u.send)
	u.mu.Unlock()
	u.conn.Close()
	if onClose != nil {
		onClose()
	}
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

// scopedUpstreams are the scoped upstreams of a link keyed by routing pin and server: its request
// loop adds them, and the answer pump of each drops it when it ends.
type scopedUpstreams struct {
	access   sync.Mutex
	byServer map[scopedKey]*scopedUpstream
	order    []scopedKey
	retired  map[*scopedUpstream]struct{}
	closed   bool
}

func (s *scopedUpstreams) forgetRetired(u *scopedUpstream) {
	s.access.Lock()
	delete(s.retired, u)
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

// get returns the upstream for key, made with create when there is none yet; if the pool is at
// maxScopedUpstreams, it retires an older entry (preferring stale-pin and idle entries) so
// active in-flight answers can finish draining instead of being dropped. Returns nil only when
// the link has ended.
func (s *scopedUpstreams) get(key scopedKey, create func() *scopedUpstream) (u *scopedUpstream, made bool) {
	s.access.Lock()
	if s.closed {
		s.access.Unlock()
		return nil, false
	}
	if existing := s.byServer[key]; existing != nil {
		s.touchLocked(key)
		s.access.Unlock()
		return existing, false
	}
	var evicted *scopedUpstream
	if len(s.byServer) >= maxScopedUpstreams && len(s.order) > 0 {
		victimIdx := s.pickEvictionVictimLocked(key.pinned)
		victimKey := s.order[victimIdx]
		s.order = append(s.order[:victimIdx], s.order[victimIdx+1:]...)
		evicted = s.byServer[victimKey]
		delete(s.byServer, victimKey)
		if evicted != nil {
			if s.retired == nil {
				s.retired = map[*scopedUpstream]struct{}{}
			}
			s.retired[evicted] = struct{}{}
		}
	}
	if s.byServer == nil {
		s.byServer = map[scopedKey]*scopedUpstream{}
	}
	u = create()
	u.onClose = func() { s.forgetRetired(u) }
	s.byServer[key] = u
	s.order = append(s.order, key)
	s.access.Unlock()
	if evicted != nil {
		evicted.retire(scopedRetireTimeout)
	}
	return u, true
}

// drop removes u, the upstream for key, unless another has taken its place, and closes it.
func (s *scopedUpstreams) drop(key scopedKey, u *scopedUpstream) {
	s.access.Lock()
	if s.byServer[key] == u {
		delete(s.byServer, key)
		s.removeOrderLocked(key)
	}
	delete(s.retired, u)
	s.access.Unlock()
	u.close()
}

// closeAll closes every active and retiring upstream, and get makes no more.
func (s *scopedUpstreams) closeAll() {
	s.access.Lock()
	all := s.byServer
	retiring := s.retired
	s.byServer, s.order, s.retired, s.closed = nil, nil, nil, true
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
