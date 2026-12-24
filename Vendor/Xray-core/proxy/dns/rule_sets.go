package dns

import (
	"context"
	"encoding/binary"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	dns_proto "github.com/xtls/xray-core/common/protocol/dns"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/net/dns/dnsmessage"
)

// Elarni: a core that holds the rules of several tunnels (app/router/rule_sets.go) has this one
// outbound for the DNS queries of the apps under all of them: the rules that lead here, and what
// the platform does to bring the queries in, are the same for every server. What differs is a
// tunnel's settings of it: the resolver the queries it does not answer are sent on to, which
// types those are, and whether AAAA answers are checked against the server's IPv6. And an app's
// resolver keeps one connection here for many queries, over moves. So each query is handled by
// what is in use when it comes: that rule set's DNS, its settings of this outbound and, for a
// query sent on, a connection to its resolver keyed by compact F5 routing.DNSContextKey so
// switches in one policy group never evict unrelated active upstreams or reset unrelated IPv6 checks.

// settings is what one tunnel sets for this outbound.
type settings struct {
	rewriteServer net.Destination
	rules         []*DNSRule
	checkIPv6     bool
}

func buildRules(config *Config) ([]*DNSRule, error) {
	rules := make([]*DNSRule, 0, len(config.Rule))
	for _, r := range config.Rule {
		rule := &DNSRule{
			action: r.Action,
			qTypes: make([]uint16, 0, len(r.QType)),
			rCode:  dnsmessage.RCode(r.RCode),
		}
		for _, t := range r.QType {
			rule.qTypes = append(rule.qTypes, uint16(t))
		}
		if r.QTypeRanges != nil {
			rule.qRanges = net.PortListFromProto(r.QTypeRanges)
		}
		if len(r.Domain) > 0 {
			m, err := geodata.DomainReg.BuildDomainMatcher(r.Domain)
			if err != nil {
				return nil, err
			}
			rule.domains = m
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

// AddRuleSet gives the handler the settings the tunnel of the rule set named name has for it:
// config is this outbound in the configuration that tunnel would have started with. Call it
// before the core starts.
func (h *Handler) AddRuleSet(name string, config *Config) error {
	if name == "" {
		return errors.New("the settings of the tunnel's own rules are the handler's own")
	}
	rules, err := buildRules(config)
	if err != nil {
		return err
	}
	set := &settings{rules: rules, checkIPv6: config.CheckIpv6}
	if config.RewriteServer != nil {
		set.rewriteServer = config.RewriteServer.AsDestination()
	}
	h.setsMu.Lock()
	defer h.setsMu.Unlock()
	if h.sets[name] != nil {
		return errors.New("the rule set ", name, " has its settings")
	}
	if set.checkIPv6 && h.ipv6 == nil {
		if h.newIPv6 == nil {
			return errors.New("the rule set ", name, " checks IPv6, and this handler has no core to check it with")
		}
		// The tunnel's own settings do not ask for the check: it runs for the sets that do.
		h.ipv6, h.ownSkipsIPv6 = h.newIPv6(), true
	}
	sets := make(map[string]*settings, len(h.sets)+1)
	for other, its := range h.sets {
		sets[other] = its
	}
	sets[name] = set
	h.sets = sets
	return nil
}

// fresh returns the context of one query on the connection of flow: what is in use now, where a
// router holds several rule sets.
func (h *Handler) fresh(flow context.Context) context.Context {
	if h.pinner == nil {
		return flow
	}
	return h.pinner.Repin(flow)
}

// settingsOf returns this outbound's settings in the tunnel ctx is routed by.
func (h *Handler) settingsOf(ctx context.Context) *settings {
	if state, ok := routing.PinnedFromContext(ctx).(routing.Pinned); ok && state != nil {
		if name := state.RuleSet(); name != "" {
			h.setsMu.Lock()
			set := h.sets[name]
			h.setsMu.Unlock()
			if set != nil {
				return set
			}
		}
	}
	return &settings{rewriteServer: h.rewriteServer, rules: h.rules, checkIPv6: h.ipv6 != nil && !h.ownSkipsIPv6}
}

func isDNSOutboundHandler(handler outbound.Handler) bool {
	if handler == nil {
		return false
	}
	holder, ok := handler.(interface{ GetOutbound() proxy.Outbound })
	if !ok {
		return false
	}
	_, isDNS := holder.GetOutbound().(*Handler)
	return isDNS
}

func (h *Handler) handlerIncarnation(tag string) uint64 {
	if tag == "" || h.handlers == nil {
		return 0
	}
	if provider, ok := h.handlers.(interface{ TagIncarnation(string) (uint64, bool) }); ok {
		if inc, present := provider.TagIncarnation(tag); present {
			return inc
		}
	}
	return 0
}

func (h *Handler) matchDomainRoute(pinned any, inboundTag, domain string) (routing.Route, outbound.Handler) {
	if h.router == nil || domain == "" {
		return nil, nil
	}
	clean := strings.TrimSuffix(strings.ToLower(domain), ".")
	if clean == "" {
		return nil, nil
	}
	ob := &session.Outbound{Target: net.TCPDestination(net.DomainAddress(clean), 443)}
	content := &session.Content{SkipDNSResolve: true}
	tag := inboundTag
	for range 8 {
		rctx := &routing_session.Context{
			Inbound:  &session.Inbound{Tag: tag},
			Outbound: ob,
			Content:  content,
			Pinned:   pinned,
		}
		var route routing.Route
		var err error
		if matcher, ok := h.router.(interface {
			MatchPinnedRoute(routing.Context) (routing.Route, error)
		}); ok {
			route, err = matcher.MatchPinnedRoute(rctx)
		} else if matcher, ok := h.router.(interface {
			MatchRoute(routing.Context) (routing.Route, error)
		}); ok {
			route, err = matcher.MatchRoute(rctx)
		} else {
			route, err = h.router.PickRoute(rctx)
		}
		if err != nil {
			if h.handlers != nil {
				return nil, h.handlers.GetDefaultHandler()
			}
			return nil, nil
		}
		if h.handlers == nil {
			return route, nil
		}
		handler := h.handlers.GetHandler(route.GetOutboundTag())
		if handler == nil {
			return route, nil
		}
		if holder, ok := handler.(interface{ GetOutbound() proxy.Outbound }); ok {
			if next, ok := holder.GetOutbound().(interface{ InboundTag() string }); ok {
				tag = next.InboundTag()
				continue
			}
		}
		return route, handler
	}
	return nil, nil
}

// dnsContextFor derives the compact comparable F5 routing.DNSContextKey for one DNS query
// without ever keying by the full routing.Pinned snapshot pointer. useContext reports whether
// internal DNS lookups should run through LookupIPContext.
func (h *Handler) dnsContextFor(now context.Context, inboundTag, domain string) (routing.DNSContextKey, bool) {
	if explicit, ok := routing.DNSContextFromContext(now); ok {
		return explicit, true
	}
	pinned := routing.PinnedFromContext(now)
	var (
		ruleSet          string
		recoverySeq      uint64
		recoveryBalancer string
		recoveryMember   string
	)
	if pp := routing.PolicyPinnedFromContext(now); pp != nil {
		ruleSet = pp.RuleSet()
		recoverySeq = pp.RecoverySequence()
		recoveryBalancer = pp.RecoveryBalancer()
		recoveryMember = pp.RecoveryMember()
	} else if p, ok := pinned.(routing.Pinned); ok && p != nil {
		ruleSet = p.RuleSet()
		recoverySeq = p.Move()
	}
	key := routing.DNSContextKey{
		View:              ruleSet,
		RuleSet:           ruleSet,
		Owner:             routing.FlowOwnerKey{Role: routing.FlowOwnerRecovery, Balancer: recoveryBalancer},
		Member:            recoveryMember,
		OwnerGeneration:   recoverySeq,
		NetworkGeneration: internet.PathGeneration(),
	}
	useCtx := pinned != nil

	if h.router != nil && domain != "" {
		route, handler := h.matchDomainRoute(pinned, inboundTag, domain)
		if !isDNSOutboundHandler(handler) {
			if pr, ok := route.(routing.PolicyRoute); ok && pr != nil && pr.PolicyGroup() != "" {
				key.Owner = routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: pr.PolicyGroup()}
				key.Member = route.GetOutboundTag()
				key.OwnerGeneration = pr.GroupGeneration()
				useCtx = true
			} else if pr, ok := route.(routing.PolicyRoute); ok && pr != nil && pr.BalancerTag() != "" && (recoveryBalancer == "" || pr.BalancerTag() == recoveryBalancer) {
				key.Owner = routing.FlowOwnerKey{Role: routing.FlowOwnerRecovery, Balancer: pr.BalancerTag()}
				key.Member = route.GetOutboundTag()
				key.OwnerGeneration = recoverySeq
			} else if route != nil {
				outTag := route.GetOutboundTag()
				if directOutbound(handler) || (handler == nil && (strings.EqualFold(outTag, "direct") || strings.EqualFold(outTag, "elarni-direct"))) {
					key.Owner = routing.FlowOwnerKey{Role: routing.FlowOwnerDirect}
					key.Member = outTag
					key.OwnerGeneration = 0
				} else {
					matchedDomain := false
					if md, ok := route.(interface{ MatchedDomain() bool }); ok && md.MatchedDomain() {
						matchedDomain = true
					}
					defaultTag := ""
					if h.handlers != nil {
						if def := h.handlers.GetDefaultHandler(); def != nil {
							defaultTag = def.Tag()
						}
					}
					isFixed := strings.HasPrefix(route.GetRuleTag(), "elarni-policy-fixed-") ||
						(matchedDomain && (recoveryBalancer != "" || (defaultTag != "" && outTag != defaultTag)))
					if isFixed {
						key.Owner = routing.FlowOwnerKey{Role: routing.FlowOwnerFixed}
						key.Member = outTag
						key.OwnerGeneration = h.handlerIncarnation(outTag)
						useCtx = true
					} else {
						key.Member = outTag
					}
				}
			} else if handler != nil && key.Member == "" {
				key.Member = handler.Tag()
			}
		}
	}
	return key, useCtx
}

// checkedUnder tells the IPv6 check which state of the tunnel the answer it is about to be asked
// of came under. What it found speaks for the server that was in use then: a move forgets only
// the default/Recovery IPv6 check state, leaving unrelated policy groups untouched.
func (h *Handler) checkedUnder(ctx context.Context) {
	h.checkedUnderKey(ctx, routing.DNSContextKey{})
}

func (h *Handler) checkedUnderKey(ctx context.Context, key routing.DNSContextKey) {
	if useIsolatedIPv6Context(ctx, key) {
		return
	}
	state, ok := routing.PinnedFromContext(ctx).(routing.Pinned)
	if !ok || state == nil {
		return
	}
	// A query that came before the move and is answered after it forgets nothing.
	for move := state.Move(); ; {
		seen := h.checkedMove.Load()
		if move <= seen {
			return
		}
		if h.checkedMove.CompareAndSwap(seen, move) {
			h.ipv6.forgetDefault()
			return
		}
	}
}

func (h *Handler) checkIPv6(now context.Context, inboundTag, domain string, ips []net.IP, asker dnsAsker, key routing.DNSContextKey) []net.IP {
	h.checkedUnderKey(now, key)
	return h.ipv6.reachableContext(now, inboundTag, domain, ips, asker, key)
}

func (s *settings) apply(qType dnsmessage.Type, domain string) (RuleAction, dnsmessage.RCode) {
	qCode := uint16(qType)
	for _, r := range s.rules {
		if r.Apply(qCode, domain) {
			return r.action, r.rCode
		}
	}
	if qType == dnsmessage.TypeA || qType == dnsmessage.TypeAAAA {
		return RuleAction_Hijack, dnsmessage.RCodeSuccess
	}
	return RuleAction_Return, dnsmessage.RCodeSuccess
}

// resolver is the DNS that answers what ctx asks.
func (h *Handler) resolver(ctx context.Context) dns.Client {
	return dns.FlowClient(ctx, h.client)
}

// upstreamSlotOf maps a DNSContextKey to its logical owner slot on a per-link upstream pool.
// View and RuleSet are stripped because a link always repins to the active Recovery rule set,
// so moving between rule sets supersedes the departed view's upstream for the same logical owner
// instead of letting departed views compete for upstream capacity.
func upstreamSlotOf(key routing.DNSContextKey) routing.DNSOwnerSlot {
	slot := key.OwnerSlot()
	slot.View = ""
	slot.RuleSet = ""
	return slot
}

func recoverySequenceFromContext(ctx context.Context) uint64 {
	if pp := routing.PolicyPinnedFromContext(ctx); pp != nil {
		return pp.RecoverySequence()
	}
	if p, ok := routing.PinnedFromContext(ctx).(routing.Pinned); ok && p != nil {
		return p.Move()
	}
	return 0
}

type retireTimerHandle struct {
	mu    sync.Mutex
	fn    func()
	timer *time.Timer
}

func newRetireTimer(grace time.Duration, fn func()) *retireTimerHandle {
	h := &retireTimerHandle{fn: fn}
	h.mu.Lock()
	h.timer = time.AfterFunc(grace, h.run)
	h.mu.Unlock()
	return h
}

func (h *retireTimerHandle) run() {
	h.mu.Lock()
	fn := h.fn
	h.fn = nil
	h.timer = nil
	h.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (h *retireTimerHandle) cancel() {
	if h == nil {
		return
	}
	h.mu.Lock()
	timer := h.timer
	h.fn = nil
	h.timer = nil
	h.mu.Unlock()
	if timer != nil {
		timer.Stop()
	}
}

type upstreamKey struct {
	ctx  routing.DNSContextKey
	dest net.Destination
}

// pendingQuery tracks an in-flight forwarded DNS query so asynchronous upstream failures can
// synthesize controlled SERVFAIL replies for protected queries without duplicating answered ones.
type pendingQuery struct {
	id        uint16
	qType     dnsmessage.Type
	domain    string
	protected bool
	expires   time.Time
}

// upstream is one connection to a resolver that queries are sent on to.
type upstream struct {
	key    upstreamKey
	conn   *outboundConn
	writer dns_proto.MessageWriter
	cancel context.CancelFunc

	mu          sync.Mutex
	pending     map[uint16]pendingQuery
	failedIDs   map[uint16]struct{}
	limits      map[uint16]int
	retired     bool
	closed      bool
	retireTimer *retireTimerHandle
	onClose     func()
}

func (u *upstream) prunePendingLocked(now time.Time) {
	for id, q := range u.pending {
		if !now.Before(q.expires) {
			delete(u.pending, id)
			delete(u.limits, id)
		}
	}
}

func (u *upstream) noteQuery(id uint16) {
	u.noteQueryMeta(id, 0, 0, "", false)
}

func (u *upstream) noteQueryLimit(id uint16, limit int) {
	u.noteQueryMeta(id, limit, 0, "", false)
}

func (u *upstream) noteQueryMeta(id uint16, limit int, qType dnsmessage.Type, domain string, protected bool) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return false
	}
	now := scopedNow()
	u.prunePendingLocked(now)
	if u.pending == nil {
		u.pending = make(map[uint16]pendingQuery)
	}
	if len(u.pending) >= 256 {
		for oldID := range u.pending {
			delete(u.pending, oldID)
			delete(u.limits, oldID)
			if len(u.pending) < 256 {
				break
			}
		}
	}
	u.pending[id] = pendingQuery{
		id:        id,
		qType:     qType,
		domain:    domain,
		protected: protected,
		expires:   now.Add(scopedQueryTimeout),
	}
	if limit > 0 {
		if u.limits == nil {
			u.limits = make(map[uint16]int)
		}
		u.limits[id] = limit
	}
	return true
}

func (u *upstream) takeLimit(id uint16) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	limit, ok := u.limits[id]
	if ok {
		delete(u.limits, id)
		return limit
	}
	return 512
}

// completeQuery atomically claims response delivery for id, removing it from pending and
// returning its UDP EDNS0 limit (default 512). It returns deliver=false if failClose already
// claimed id to synthesize a SERVFAIL, ensuring mutually exclusive single-reply ownership.
func (u *upstream) completeQuery(id uint16) (int, bool) {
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
	shouldClose := u.retired && !u.closed && len(u.pending) == 0
	u.mu.Unlock()
	if shouldClose {
		u.close()
	}
	return limit, !alreadyFailed
}

func (u *upstream) doneQuery(id uint16) {
	_, _ = u.completeQuery(id)
}

func (u *upstream) retire(grace time.Duration) {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	u.retired = true
	u.prunePendingLocked(scopedNow())
	if len(u.pending) == 0 || grace <= 0 {
		u.mu.Unlock()
		u.close()
		return
	}
	if u.retireTimer == nil {
		u.retireTimer = newRetireTimer(grace, u.close)
	}
	u.mu.Unlock()
}

func (u *upstream) close() {
	u.closeInternal(false)
}

func (u *upstream) failClose() []pendingQuery {
	return u.closeInternal(true)
}

func (u *upstream) closeInternal(collectProtected bool) []pendingQuery {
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
	timer := u.retireTimer
	u.retireTimer = nil
	onClose := u.onClose
	u.onClose = nil
	u.pending = nil
	u.limits = nil
	cancel := u.cancel
	u.mu.Unlock()

	timer.cancel()
	if cancel != nil {
		cancel()
	}
	u.conn.Close()
	if onClose != nil {
		onClose()
	}
	return pending
}

// upstreams are the connections one connection of an app's resolver has open to resolvers,
// keyed by compact F5 routing.DNSContextKey + destination so switching one policy group retires
// only that group's upstream with a bounded drain deadline and never evicts unrelated owners.
type upstreams struct {
	target      net.Destination
	srcNetwork  net.Network
	dialer      internet.Dialer
	hasPolicies bool
	// replies gives the reply read from an upstream to the app; failReply synthesizes a
	// controlled SERVFAIL when a protected upstream fails asynchronously; ended is told the error
	// that ended the reading of a sole non-policy upstream.
	replies   func(*buf.Buffer) error
	failReply func(pendingQuery)
	ended     func(error)
	limit     int

	mu            sync.Mutex
	open          map[upstreamKey]*upstream
	bySlot        map[routing.DNSOwnerSlot]upstreamKey
	retiring      map[*upstream]struct{}
	retiringOrder []*upstream
	hasRuleSet    bool
	latestRuleSet string
	latestRecSeq  uint64
	closed        bool
}

const (
	defaultMaxUpstreams  = 16
	maxRetiringUpstreams = 16
)

func (u *upstreams) effectiveLimitLocked() int {
	if u.limit > 0 {
		return u.limit
	}
	return defaultMaxUpstreams
}

func (u *upstreams) forgetRetired(up *upstream) {
	u.mu.Lock()
	delete(u.retiring, up)
	u.retiringOrder = slices.DeleteFunc(u.retiringOrder, func(other *upstream) bool { return other == up })
	u.mu.Unlock()
}

func (u *upstreams) moveToRetiringLocked(key upstreamKey, list *[]*upstream) {
	up := u.open[key]
	if up == nil {
		return
	}
	delete(u.open, key)
	slot := upstreamSlotOf(key.ctx)
	if curKey, ok := u.bySlot[slot]; ok && curKey == key {
		delete(u.bySlot, slot)
	}
	if u.retiring == nil {
		u.retiring = make(map[*upstream]struct{})
	}
	if _, already := u.retiring[up]; !already {
		u.retiring[up] = struct{}{}
		u.retiringOrder = append(u.retiringOrder, up)
	}
	*list = append(*list, up)
}

func (u *upstreams) trimRetiringLocked(preferredSlot routing.DNSOwnerSlot) []*upstream {
	var forceClose []*upstream
	for len(u.retiringOrder) > maxRetiringUpstreams {
		victimIdx := -1
		for i, up := range u.retiringOrder {
			if upstreamSlotOf(up.key.ctx) == preferredSlot {
				victimIdx = i
				break
			}
		}
		if victimIdx < 0 {
			victimIdx = 0
		}
		victim := u.retiringOrder[victimIdx]
		u.retiringOrder = append(u.retiringOrder[:victimIdx], u.retiringOrder[victimIdx+1:]...)
		delete(u.retiring, victim)
		forceClose = append(forceClose, victim)
	}
	return forceClose
}

// of returns the connection for the queries of ctx, whose F5 key is key and settings are set;
// it is dialed when the first query is written to it. Exhausting the active cap with distinct
// owners fails closed with dns.ErrContextLimitExceeded and never evicts or reuses another owner.
func (u *upstreams) of(now context.Context, key routing.DNSContextKey, set *settings, dialCtxFn func(context.Context, routing.DNSContextKey) context.Context) (*upstream, error) {
	dest := u.target
	if set.rewriteServer.Network != net.Network_Unknown {
		dest.Network = set.rewriteServer.Network
	}
	if set.rewriteServer.Address != nil {
		dest.Address = set.rewriteServer.Address
	}
	if set.rewriteServer.Port != 0 {
		dest.Port = set.rewriteServer.Port
	}
	uKey := upstreamKey{ctx: key, dest: dest}
	slot := upstreamSlotOf(key)
	recSeq := recoverySequenceFromContext(now)

	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return nil, errors.New("outbound connection closed")
	}
	if u.hasRuleSet && recSeq < u.latestRecSeq && key.RuleSet != u.latestRuleSet {
		u.mu.Unlock()
		return nil, dns.ErrStaleContext
	}
	if up := u.open[uKey]; up != nil {
		if !u.hasRuleSet || recSeq > u.latestRecSeq {
			u.hasRuleSet = true
			u.latestRuleSet = key.RuleSet
			u.latestRecSeq = recSeq
		}
		u.mu.Unlock()
		return up, nil
	}

	if prevKey, hasPrev := u.bySlot[slot]; hasPrev && prevKey != uKey {
		if isStaleDNSContextKey(key, prevKey.ctx) {
			u.mu.Unlock()
			return nil, dns.ErrStaleContext
		}
	}

	var toRetire []*upstream
	ruleSetChanged := u.hasRuleSet && recSeq > u.latestRecSeq && key.RuleSet != u.latestRuleSet
	for existingKey := range u.open {
		if existingKey.ctx.NetworkGeneration < key.NetworkGeneration || (ruleSetChanged && existingKey.ctx.RuleSet != key.RuleSet) {
			u.moveToRetiringLocked(existingKey, &toRetire)
		}
	}
	if prevKey, hasPrev := u.bySlot[slot]; hasPrev && prevKey != uKey {
		u.moveToRetiringLocked(prevKey, &toRetire)
	}
	if !u.hasRuleSet || recSeq > u.latestRecSeq {
		u.hasRuleSet = true
		u.latestRuleSet = key.RuleSet
		u.latestRecSeq = recSeq
	}

	if len(u.open) >= u.effectiveLimitLocked() {
		forceClose := u.trimRetiringLocked(slot)
		u.mu.Unlock()
		for _, old := range forceClose {
			old.close()
		}
		for _, old := range toRetire {
			old.retire(scopedRetireTimeout)
		}
		return nil, dns.ErrContextLimitExceeded
	}

	dialCtx, dialCancel := context.WithCancel(dialCtxFn(now, key))
	errors.LogInfo(dialCtx, "handling DNS traffic to ", dest)
	conn := &outboundConn{connReady: make(chan struct{}, 1)}
	conn.dialer = func() (stat.Connection, error) { return u.dialer.Dial(dialCtx, dest) }
	up := &upstream{key: uKey, conn: conn, cancel: dialCancel}
	up.onClose = func() { u.forgetRetired(up) }
	var reader dns_proto.MessageReader
	if dest.Network == net.Network_TCP {
		reader = dns_proto.NewTCPReader(buf.NewReader(conn))
		up.writer = &dns_proto.TCPWriter{Writer: buf.NewWriter(conn)}
	} else {
		reader = &dns_proto.UDPReader{Reader: buf.NewPacketReader(conn)}
		up.writer = &dns_proto.UDPWriter{Writer: buf.NewWriter(conn)}
	}
	if u.open == nil {
		u.open = make(map[upstreamKey]*upstream)
	}
	if u.bySlot == nil {
		u.bySlot = make(map[routing.DNSOwnerSlot]upstreamKey)
	}
	u.open[uKey] = up
	u.bySlot[slot] = uKey
	forceClose := u.trimRetiringLocked(slot)
	u.mu.Unlock()

	for _, old := range forceClose {
		old.close()
	}
	for _, old := range toRetire {
		old.retire(scopedRetireTimeout)
	}
	go u.read(uKey, up, reader)
	return up, nil
}

// drop removes up from active/retiring tracking and closes it.
func (u *upstreams) drop(up *upstream) {
	if up == nil {
		return
	}
	u.detach(up)
	up.close()
}

// failDrop removes up from active/retiring tracking, closes it, and returns any still-pending
// protected queries so the caller can emit controlled SERVFAIL replies without duplicates.
func (u *upstreams) failDrop(up *upstream) []pendingQuery {
	if up == nil {
		return nil
	}
	u.detach(up)
	return up.failClose()
}

func (u *upstreams) detach(up *upstream) {
	u.mu.Lock()
	if u.open[up.key] == up {
		delete(u.open, up.key)
		slot := upstreamSlotOf(up.key.ctx)
		if curKey, ok := u.bySlot[slot]; ok && curKey == up.key {
			delete(u.bySlot, slot)
		}
	}
	delete(u.retiring, up)
	u.retiringOrder = slices.DeleteFunc(u.retiringOrder, func(other *upstream) bool { return other == up })
	u.mu.Unlock()
}

// read gives the app what up answers. A sole non-policy upstream ends the app link on error as
// before; a retired upstream or one sharing the link with other owners closes only itself and
// synthesizes controlled SERVFAIL replies for still-pending protected queries on upstream failure.
func (u *upstreams) read(key upstreamKey, up *upstream, reader dns_proto.MessageReader) {
	// The reader takes its 64 KiB scratch on the first read, and most flows are answered here and never dial.
	if _, open := <-up.conn.connReady; !open {
		return
	}
	truncateForUDP := u.srcNetwork != net.Network_TCP && key.dest.Network == net.Network_TCP
	for {
		b, readErr := reader.ReadMessage()
		var writeErr error
		if readErr == nil {
			var respID uint16
			hasID := b.Len() >= 2
			limit := 512
			if hasID {
				respID = binary.BigEndian.Uint16(b.Bytes()[:2])
				var deliver bool
				limit, deliver = up.completeQuery(respID)
				if !deliver {
					// Concurrent failClose already claimed this protected query ID to emit SERVFAIL.
					b.Release()
					continue
				}
			}
			if truncateForUDP && int(b.Len()) > limit {
				truncated, ok := truncateUDPResponse(b.Bytes())
				b.Release()
				if !ok {
					continue
				}
				b = truncated
			}
			writeErr = u.replies(b)
		}
		if readErr != nil || writeErr != nil {
			u.mu.Lock()
			linkClosed := u.closed
			active := !u.closed && u.open[key] == up
			soleNonPolicy := active && len(u.open) == 1 && !key.ctx.PinEgress() && !u.hasPolicies
			if active && !soleNonPolicy {
				delete(u.open, key)
				slot := upstreamSlotOf(key.ctx)
				if curKey, ok := u.bySlot[slot]; ok && curKey == key {
					delete(u.bySlot, slot)
				}
			}
			delete(u.retiring, up)
			u.retiringOrder = slices.DeleteFunc(u.retiringOrder, func(other *upstream) bool { return other == up })
			u.mu.Unlock()
			if soleNonPolicy {
				if readErr != nil {
					u.ended(readErr)
				} else {
					u.ended(writeErr)
				}
			} else if readErr != nil && !linkClosed {
				pending := up.failClose()
				if u.failReply != nil {
					for _, q := range pending {
						u.failReply(q)
					}
				}
			} else {
				up.close()
			}
			return
		}
	}
}

func (u *upstreams) close() {
	u.mu.Lock()
	u.closed = true
	all := u.open
	retiring := u.retiring
	u.open, u.bySlot, u.retiring, u.retiringOrder = nil, nil, nil, nil
	u.mu.Unlock()
	for _, up := range all {
		up.close()
	}
	for up := range retiring {
		up.close()
	}
}

// RemoveRuleSet takes back the settings of the rule set named name: of one that could not be
// installed, and routes nothing.
func (h *Handler) RemoveRuleSet(name string) {
	h.setsMu.Lock()
	defer h.setsMu.Unlock()
	if h.sets[name] == nil {
		return
	}
	sets := make(map[string]*settings, len(h.sets))
	for other, its := range h.sets {
		if other != name {
			sets[other] = its
		}
	}
	h.sets = sets
}
