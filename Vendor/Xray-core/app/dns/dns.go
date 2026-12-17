// Package dns is an implementation of core.DNS feature.
package dns

import (
	"context"
	go_errors "errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/flightrecorder"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/probe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
)

// DNS is a DNS rely server.
type DNS struct {
	sync.Mutex
	disableFallback        bool
	disableFallbackIfMatch bool
	enableParallelQuery    bool
	ipOption               *dns.IPOption
	hosts                  *StaticHosts
	clients                []*Client
	ctx                    context.Context
	domainMatcher          geodata.DomainMatcher
	matcherInfos           []*DomainMatcherInfo
	tag                    string
	checkSystem            bool
	script                 *scriptEngine
	stopRetiring           func()
	// Elarni: System DNS, nil when no name is listed for it (system.go).
	system *systemLookup
	// Elarni: the DNS of the other rule sets by name, held by the DNS of the tunnel's own rules,
	// which is their parent (views.go). Under the mutex, with started and closed.
	views   map[string]*DNS
	parent  *DNS
	pool    *contextPool
	ohm     outbound.Manager
	started bool
	closed  bool
}

// DomainMatcherInfo contains information attached to index returned by Server.domainMatcher.
type DomainMatcherInfo struct {
	clientIdx  uint16
	domainRule string
}

// New creates a new DNS server with given configuration.
func New(ctx context.Context, config *Config) (*DNS, error) {
	// Elarni: what this DNS sends is routed by its own rule set also while another is in use;
	// made without one it is the DNS of the tunnel's own rules (views.go).
	if unbound(ctx) {
		ctx = routing.ContextWithRuleSet(ctx, "")
	}
	var clientIP net.IP
	switch len(config.ClientIp) {
	case 0, net.IPv4len, net.IPv6len:
		clientIP = net.IP(config.ClientIp)
	default:
		return nil, errors.New("unexpected client IP length ", len(config.ClientIp))
	}

	var ipOption dns.IPOption
	checkSystem := false
	switch config.QueryStrategy {
	case QueryStrategy_USE_IP:
		ipOption = dns.IPOption{
			IPv4Enable: true,
			IPv6Enable: true,
			FakeEnable: false,
		}
	case QueryStrategy_USE_SYS:
		ipOption = dns.IPOption{
			IPv4Enable: true,
			IPv6Enable: true,
			FakeEnable: false,
		}
		checkSystem = true
	case QueryStrategy_USE_IP4:
		ipOption = dns.IPOption{
			IPv4Enable: true,
			IPv6Enable: false,
			FakeEnable: false,
		}
	case QueryStrategy_USE_IP6:
		ipOption = dns.IPOption{
			IPv4Enable: false,
			IPv6Enable: true,
			FakeEnable: false,
		}
	default:
		return nil, errors.New("unexpected query strategy ", config.QueryStrategy)
	}

	hosts, err := NewStaticHosts(config.StaticHosts)
	if err != nil {
		return nil, errors.New("failed to create hosts").Base(err)
	}

	system, err := newSystemLookup(config.SystemLookup)
	if err != nil {
		return nil, err
	}

	defaultTag := config.Tag
	if len(config.Tag) == 0 {
		defaultTag = generateRandomTag()
	}

	clients := make([]*Client, 0, len(config.NameServer))
	matcherInfos := make([]*DomainMatcherInfo, 0)
	effectiveRules := make([]*geodata.DomainRule, 0)

	for _, ns := range config.NameServer {
		clientIdx := len(clients)
		updateRules := func(isLocalNameServer bool) {
			// Prioritize local domains with specific TLDs or those without any dot for the local DNS
			if isLocalNameServer {
				effectiveRules = append(effectiveRules, localTLDsAndDotlessDomainsRules...)
				for _, rule := range localTLDsAndDotlessDomainsRules {
					matcherInfos = append(matcherInfos, &DomainMatcherInfo{
						clientIdx:  uint16(clientIdx),
						domainRule: rule.String(),
					})
				}
			}

			effectiveRules = append(effectiveRules, ns.Domain...)
			for _, rule := range ns.Domain {
				matcherInfos = append(matcherInfos, &DomainMatcherInfo{
					clientIdx:  uint16(clientIdx),
					domainRule: rule.String(),
				})
			}
		}

		myClientIP := clientIP
		switch len(ns.ClientIp) {
		case net.IPv4len, net.IPv6len:
			myClientIP = net.IP(ns.ClientIp)
		}

		disableCache := config.DisableCache
		if ns.DisableCache != nil {
			disableCache = *ns.DisableCache
		}

		serveStale := config.ServeStale
		if ns.ServeStale != nil {
			serveStale = *ns.ServeStale
		}

		serveExpiredTTL := config.ServeExpiredTTL
		if ns.ServeExpiredTTL != nil {
			serveExpiredTTL = *ns.ServeExpiredTTL
		}

		tag := defaultTag
		if len(ns.Tag) > 0 {
			tag = ns.Tag
		}

		clientIPOption := ResolveIpOptionOverride(ns.QueryStrategy, ipOption)
		if !clientIPOption.IPv4Enable && !clientIPOption.IPv6Enable {
			return nil, errors.New("no QueryStrategy available for ", ns.Address)
		}

		client, err := NewClient(ctx, ns, myClientIP, disableCache, serveStale, serveExpiredTTL, tag, clientIPOption, updateRules)
		if err != nil {
			return nil, errors.New("failed to create client").Base(err)
		}
		clients = append(clients, client)
	}

	var domainMatcher geodata.DomainMatcher
	if len(effectiveRules) > 0 {
		domainMatcher, err = geodata.DomainReg.BuildDomainMatcher(effectiveRules)
		if err != nil {
			return nil, err
		}
	}

	// If there is no DNS client in config, add a `localhost` DNS client
	if len(clients) == 0 {
		clients = append(clients, NewLocalDNSClient(ipOption))
	}

	var script *scriptEngine
	if config.Script != "" {
		if script, err = newScriptEngine(config.Script); err != nil {
			return nil, errors.New("failed to prepare DNS script").Base(err)
		}
	}

	// Elarni: marks queries originated by this DNS instance (or one of its rule-set views) so
	// IsOwnLink identifies internal DNS traffic by context origin instead of matching inbound tags
	// across standby views.
	server := &DNS{
		hosts:                  hosts,
		ipOption:               &ipOption,
		clients:                clients,
		ctx:                    ctx,
		domainMatcher:          domainMatcher,
		matcherInfos:           matcherInfos,
		tag:                    defaultTag,
		disableFallback:        config.DisableFallback,
		disableFallbackIfMatch: config.DisableFallbackIfMatch,
		enableParallelQuery:    config.EnableParallelQuery,
		checkSystem:            checkSystem,
		script:                 script,
		system:                 system,
		pool:                   newContextPool(),
	}
	server.ctx = context.WithValue(ctx, ownLinkKey{}, server)
	if core.FromContext(ctx) != nil {
		_ = core.RequireFeatures(ctx, func(ohm outbound.Manager) {
			server.Lock()
			server.ohm = ohm
			server.Unlock()
		})
	}
	return server, nil
}

// Type implements common.HasType.
func (*DNS) Type() interface{} {
	return dns.ClientType()
}

// Start implements common.Runnable.
func (s *DNS) Start() error {
	if s.script != nil {
		if err := s.script.start(s); err != nil {
			return errors.New("failed to initialize DNS script").Base(err)
		}
	}
	// Elarni: what System DNS asked on a path the device left is not taken (system.go).
	s.system.start()
	// Elarni: name server connections left on the old path after a network change stalled every query on them.
	s.stopRetiring = onSocketPathChange(func(grace time.Duration) {
		for _, client := range s.clients {
			if server, ok := client.server.(interface{ retire(time.Duration) }); ok {
				server.retire(grace)
			}
		}
		if s.parent == nil {
			s.retireOnPathChange(grace)
		}
	})
	// Elarni: and the DNS of every other rule set, each with its own connections to retire.
	s.Lock()
	defer s.Unlock()
	s.started = true
	for _, view := range s.views {
		if err := view.Start(); err != nil {
			return err
		}
	}
	return nil
}

// Close implements common.Closable.
func (s *DNS) Close() error {
	// Elarni: with the DNS of every other rule set and every isolated F5 context.
	s.Lock()
	views := s.views
	pool := s.pool
	parent := s.parent
	s.views, s.closed = nil, true
	s.Unlock()
	if pool != nil {
		if parent == nil {
			pool.closeAll()
		} else {
			pool.closeView(s)
		}
	}
	for _, view := range views {
		view.Close()
	}
	if s.stopRetiring != nil {
		s.stopRetiring()
	}
	s.system.close()
	if s.script != nil {
		s.script.close()
	}
	for _, client := range s.clients {
		common.Close(client.server)
	}
	return nil
}

// ownLinkKey identifies a query originated by a DNS instance (or one of its rule-set views).
type ownLinkKey struct{}

// IsOwnLink implements proxy.dns.ownLinkVerifier
func (s *DNS) IsOwnLink(ctx context.Context) bool {
	// Elarni: identify internal DNS traffic by the originating DNS instance in ctx, never by
	// matching an inbound tag against standby views (whose tag could collide with a real listener).
	if origin, ok := ctx.Value(ownLinkKey{}).(*DNS); ok && origin != nil {
		return slices.Contains(s.every(), origin)
	}
	return false
}

// MayUseSystemResolver reports whether any name server configured here could
// still resolve through the system resolver. That is what happens when no name
// server is configured at all, and it is also what a name server pointed at
// "localhost" does. Callers that are about to redirect the system resolver need
// to know, because a resolution path that reaches it would then loop back to
// them.
//
// Any such server is enough: name servers can be selected per domain, so a
// single local one makes some query reach the system resolver even when
// independent upstreams are configured alongside it.
func (s *DNS) MayUseSystemResolver() bool {
	// Elarni: the DNS of any rule set: the tunnel may move to it.
	for _, view := range s.every() {
		if len(view.clients) == 0 {
			return true
		}
		for _, client := range view.clients {
			if _, isLocal := client.server.(*LocalNameServer); isLocal {
				return true
			}
		}
	}
	return false
}

// LookupIP implements dns.Client.
func (s *DNS) LookupIP(domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	return s.lookupIP(domain, option, true)
}

// lookupIP is LookupIP; an answer that no app is given is not recorded as one (Elarni: Standby).
func (s *DNS) lookupIP(domain string, option dns.IPOption, record bool) (result []net.IP, ttl uint32, lookupErr error) {
	return s.lookupIPWith(s.ctx, s.clients, domain, option, record)
}

func (s *DNS) lookupIPWith(ctx context.Context, clients []*Client, domain string, option dns.IPOption, record bool) (result []net.IP, ttl uint32, lookupErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if flightrecorder.Enabled() {
		id, started := flightrecorder.NextID(), time.Now()
		flightrecorder.Record(flightrecorder.Event{Name: "dns_start", Connection: id})
		defer func() {
			flightrecorder.Record(flightrecorder.Event{Name: "dns_done", Connection: id, Code: probe.Code(lookupErr), Values: map[string]int64{"elapsed_ms": time.Since(started).Milliseconds(), "answers": int64(len(result))}})
		}()
	}
	// Normalize the FQDN form query
	domain = strings.TrimSuffix(domain, ".")
	// Elarni: under the name as asked, also when the hosts replace it with another name.
	defer func(asked string) {
		if lookupErr == nil && record {
			given.record(asked, result, ttl)
		}
	}(domain)
	target := probe.IsTarget(ctx, domain)
	if target {
		probe.Emit(ctx, "target_dns_start", nil, 0)
		defer func() { probe.Emit(ctx, "target_dns_done", lookupErr, 0) }()
	}
	if domain == "" {
		return nil, 0, errors.New("empty domain name")
	}

	option = s.allowedFamilies(option)
	if !option.IPv4Enable && !option.IPv6Enable {
		return nil, 0, dns.ErrEmptyResponse
	}

	// Static host lookup
	switch addrs, err := s.hosts.Lookup(domain, option); {
	case err != nil:
		if go_errors.Is(err, dns.ErrEmptyResponse) {
			return nil, 0, dns.ErrEmptyResponse
		}
		return nil, 0, errors.New("returning nil for domain ", domain).Base(err)
	case addrs == nil: // Domain not recorded in static host
		break
	case len(addrs) == 0: // Domain recorded, but no valid IP returned (e.g. IPv4 address with only IPv6 enabled)
		return nil, 0, dns.ErrEmptyResponse
	case len(addrs) == 1 && addrs[0].Family().IsDomain(): // Domain replacement
		errors.LogInfo(ctx, "domain replaced: ", domain, " -> ", addrs[0].Domain())
		domain = addrs[0].Domain()
	default: // Successfully found ip records in static host
		errors.LogInfo(ctx, "returning ", len(addrs), " IP(s) for domain ", domain, " -> ", addrs)
		ips, err := toNetIP(addrs)
		if err != nil {
			return nil, 0, err
		}
		if target {
			probe.Emit(ctx, "target_dns_hosts", nil, 0)
		}
		return ips, 10, nil // Hosts ttl is 10
	}

	// Elarni: System DNS for a name listed for it, before any name server; without a usable answer
	// the lookup goes on as if the step were absent (system.go). Protected F5 contexts and policy
	// preliminary lookups never consult local system DNS (F6).
	if s.system != nil && !skipSystemDNS(ctx) && s.system.covers(domain) {
		ips, ttl, ok := s.system.lookupIP(ctx, domain, option)
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		if s.system.currentPath() == nil {
			return nil, 0, context.Canceled
		}
		if ok {
			errors.LogInfo(ctx, "System DNS returning ", len(ips), " IP(s) for domain ", domain, " -> ", ips)
			return ips, ttl, nil
		}
	}

	// Name servers lookup
	if target {
		probe.Emit(ctx, "target_dns_resolver", nil, 0)
	}
	if s.script != nil {
		return s.script.query(domain, option)
	}
	if s.enableParallelQuery {
		return s.parallelQueryWith(ctx, clients, domain, option)
	} else {
		return s.serialQueryWith(ctx, clients, domain, option)
	}
}

func skipSystemDNS(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	if routing.SkipSystemDNSFromContext(ctx) || routing.DNSEgressPinnedFromContext(ctx) {
		return true
	}
	if key, ok := routing.DNSContextFromContext(ctx); ok && key.PinEgress() {
		return true
	}
	return session.GetForcedOutboundTagFromContext(ctx) != ""
}

// LookupHosts implements dns.HostsLookup.
func (s *DNS) LookupHosts(domain string) []net.IP {
	option := s.allowedFamilies(dns.IPOption{IPv4Enable: true, IPv6Enable: true})
	addrs, err := s.hosts.Lookup(strings.TrimSuffix(domain, "."), option)
	if err != nil || len(addrs) == 0 {
		return nil
	}
	// A name that maps to another name still needs a resolver.
	ips, err := toNetIP(addrs)
	if err != nil {
		return nil
	}
	return ips
}

// Answered implements dns.AnswerLookup.
func (s *DNS) Answered(domain string, ip net.IP) bool {
	return given.gave(domain, ip)
}

// PinsHost implements dns.AnswerLookup.
func (s *DNS) PinsHost(domain string) bool {
	addrs, err := s.hosts.Lookup(strings.TrimSuffix(domain, "."), dns.IPOption{IPv4Enable: true, IPv6Enable: true})
	return err != nil || addrs != nil
}

// ServerFor implements dns.ServerLookup: among the servers that the domain rules name for domain,
// in the order sortClients asks them, the first with a plain DNS endpoint and the DNS config's own
// tag. Stops at the first matched client with finalQuery set, as sortClients does. The servers
// asked as a fallback are not considered.
func (s *DNS) ServerFor(domain string) (net.Destination, bool) {
	if s.domainMatcher == nil {
		return net.Destination{}, false
	}
	matches := s.domainMatcher.Match(strings.TrimSuffix(strings.ToLower(domain), "."))
	slices.Sort(matches)
	for _, match := range matches {
		client := s.clients[s.matcherInfos[match].clientIdx]
		if client.tag == s.tag && client.endpoint.Address != nil {
			return client.endpoint, true
		}
		if client.finalQuery {
			return net.Destination{}, false
		}
	}
	return net.Destination{}, false
}

func (s *DNS) allowedFamilies(option dns.IPOption) dns.IPOption {
	if s.checkSystem {
		supportIPv4, supportIPv6 := utils.CheckRoutes()
		option.IPv4Enable = option.IPv4Enable && supportIPv4
		option.IPv6Enable = option.IPv6Enable && supportIPv6
	} else {
		option.IPv4Enable = option.IPv4Enable && s.ipOption.IPv4Enable
		option.IPv6Enable = option.IPv6Enable && s.ipOption.IPv6Enable
	}
	return option
}

func (s *DNS) sortClients(domain string) []*Client {
	return s.sortClientsWith(s.ctx, s.clients, domain)
}

func (s *DNS) sortClientsWith(ctx context.Context, allClients []*Client, domain string) []*Client {
	clients := make([]*Client, 0, len(allClients))
	clientUsed := make([]bool, len(allClients))
	clientNames := make([]string, 0, len(allClients))
	domainRules := []string{}

	// Priority domain matching
	hasMatch := false
	if s.domainMatcher != nil {
		matchSlice := s.domainMatcher.Match(strings.ToLower(domain))
		sort.Slice(matchSlice, func(i, j int) bool {
			return matchSlice[i] < matchSlice[j]
		})
		for _, match := range matchSlice {
			info := s.matcherInfos[match]
			client := allClients[info.clientIdx]
			domainRule := info.domainRule
			domainRules = append(domainRules, fmt.Sprintf("%s(DNS idx:%d)", domainRule, info.clientIdx))
			if clientUsed[info.clientIdx] {
				continue
			}
			clientUsed[info.clientIdx] = true
			clients = append(clients, client)
			clientNames = append(clientNames, client.Name())
			hasMatch = true
			if client.finalQuery {
				logDecision(ctx, domain, domainRules, clientNames)
				return clients
			}
		}
	}

	if !(s.disableFallback || s.disableFallbackIfMatch && hasMatch) {
		// Default round-robin query
		for idx, client := range allClients {
			if clientUsed[idx] || client.skipFallback {
				continue
			}
			clientUsed[idx] = true
			clients = append(clients, client)
			clientNames = append(clientNames, client.Name())
			if client.finalQuery {
				logDecision(ctx, domain, domainRules, clientNames)
				return clients
			}
		}
	}

	logDecision(ctx, domain, domainRules, clientNames)

	if len(clients) == 0 {
		if len(allClients) > 0 {
			clients = append(clients, allClients[0])
			clientNames = append(clientNames, allClients[0].Name())
			errors.LogWarning(ctx, "domain ", domain, " will use the first DNS: ", clientNames)
		} else {
			errors.LogError(ctx, "no DNS clients available for domain ", domain, " and no default clients configured")
		}
	}

	return clients
}

func logDecision(ctx context.Context, domain string, domainRules []string, clientNames []string) {
	if len(domainRules) > 0 {
		errors.LogDebug(ctx, "domain ", domain, " matches following rules: ", domainRules)
	}
	if len(clientNames) > 0 {
		errors.LogDebug(ctx, "domain ", domain, " will use DNS in order: ", clientNames)
	}
}

func mergeQueryErrors(domain string, errs []error) error {
	if len(errs) == 0 {
		return dns.ErrEmptyResponse
	}

	var noRNF error
	for _, err := range errs {
		if go_errors.Is(err, errRecordNotFound) {
			continue // server no response, ignore
		} else if noRNF == nil {
			noRNF = err
		} else if !go_errors.Is(err, noRNF) {
			return errors.New("returning nil for domain ", domain).Base(errors.Combine(errs...))
		}
	}
	if go_errors.Is(noRNF, dns.ErrEmptyResponse) {
		return dns.ErrEmptyResponse
	}
	if noRNF == nil {
		noRNF = errRecordNotFound
	}
	return errors.New("returning nil for domain ", domain).Base(noRNF)
}

func (s *DNS) serialQuery(domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	return s.serialQueryWith(s.ctx, s.clients, domain, option)
}

func (s *DNS) serialQueryWith(ctx context.Context, allClients []*Client, domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	var errs []error
	for _, client := range s.sortClientsWith(ctx, allClients, domain) {
		if !option.FakeEnable && strings.EqualFold(client.Name(), "FakeDNS") {
			errors.LogDebug(ctx, "skip DNS resolution for domain ", domain, " at server ", client.Name())
			continue
		}

		ips, ttl, answeredEmpty, err := client.queryIP(ctx, domain, option)

		if len(ips) > 0 {
			return ips, ttl, nil
		}

		errors.LogInfoInner(ctx, err, "failed to lookup ip for domain ", domain, " at server ", client.Name(), " in serial query mode")
		// Elarni: a resolver that answered an AAAA query without records said the name has no IPv6
		// address; the next one would give the same answer or, often without an IPv6 route itself,
		// none until its timeout.
		if answeredEmpty && option.IPv6Enable && !option.IPv4Enable {
			return nil, 0, dns.ErrEmptyResponse
		}
		if err == nil {
			err = dns.ErrEmptyResponse
		}
		errs = append(errs, err)
	}
	return nil, 0, mergeQueryErrors(domain, errs)
}

func (s *DNS) parallelQuery(domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	return s.parallelQueryWith(s.ctx, s.clients, domain, option)
}

func (s *DNS) parallelQueryWith(ctx context.Context, allClients []*Client, domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	var errs []error
	clients := s.sortClientsWith(ctx, allClients, domain)

	resultsChan := asyncQueryAll(domain, option, clients, ctx)

	groups, groupOf := makeGroups( /*s.ctx,*/ clients)
	results := make([]*queryResult, len(clients))
	pending := make([]int, len(groups))
	for gi, g := range groups {
		pending[gi] = g.end - g.start + 1
	}

	nextGroup := 0
	for range clients {
		result := <-resultsChan
		results[result.index] = &result

		gi := groupOf[result.index]
		pending[gi]--

		for nextGroup < len(groups) {
			g := groups[nextGroup]

			// group race, minimum rtt -> return
			for j := g.start; j <= g.end; j++ {
				r := results[j]
				if r != nil && r.err == nil && len(r.ips) > 0 {
					return r.ips, r.ttl, nil
				}
			}
			// Elarni: as in serial mode, a resolver of this group that answered an AAAA query
			// cleanly without records said the name has no IPv6 address; the next groups are not
			// waited for.
			if option.IPv6Enable && !option.IPv4Enable {
				for j := g.start; j <= g.end; j++ {
					if r := results[j]; r != nil && r.answeredEmpty {
						return nil, 0, dns.ErrEmptyResponse
					}
				}
			}

			// current group is incomplete and no one success -> continue pending
			if pending[nextGroup] > 0 {
				break
			}

			// all failed -> log and continue next group
			for j := g.start; j <= g.end; j++ {
				r := results[j]
				e := r.err
				if e == nil {
					e = dns.ErrEmptyResponse
				}
				errors.LogInfoInner(ctx, e, "failed to lookup ip for domain ", domain, " at server ", clients[j].Name(), " in parallel query mode")
				errs = append(errs, e)
			}
			nextGroup++
		}
	}

	return nil, 0, mergeQueryErrors(domain, errs)
}

type queryResult struct {
	ips   []net.IP
	ttl   uint32
	err   error
	index int
	// Elarni: see Client.queryIP
	answeredEmpty bool
}

func asyncQueryAll(domain string, option dns.IPOption, clients []*Client, ctx context.Context) chan queryResult {
	if len(clients) == 0 {
		ch := make(chan queryResult)
		close(ch)
		return ch
	}

	ch := make(chan queryResult, len(clients))
	for i, client := range clients {
		if !option.FakeEnable && strings.EqualFold(client.Name(), "FakeDNS") {
			errors.LogDebug(ctx, "skip DNS resolution for domain ", domain, " at server ", client.Name())
			ch <- queryResult{err: dns.ErrEmptyResponse, index: i}
			continue
		}

		go func(i int, c *Client) {
			qctx := ctx
			if !c.server.IsDisableCache() {
				nctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.timeoutMs*2)
				qctx = nctx
				defer cancel()
			}
			ips, ttl, answeredEmpty, err := c.queryIP(qctx, domain, option)
			ch <- queryResult{ips: ips, ttl: ttl, err: err, index: i, answeredEmpty: answeredEmpty}
		}(i, client)
	}
	return ch
}

type group struct{ start, end int }

// merge only adjacent and rule-equivalent Client into a single group
func makeGroups( /*ctx context.Context,*/ clients []*Client) ([]group, []int) {
	n := len(clients)
	if n == 0 {
		return nil, nil
	}
	groups := make([]group, 0, n)
	groupOf := make([]int, n)

	s, e := 0, 0
	for i := 1; i < n; i++ {
		if clients[i-1].policyID == clients[i].policyID {
			e = i
		} else {
			for k := s; k <= e; k++ {
				groupOf[k] = len(groups)
			}
			groups = append(groups, group{start: s, end: e})
			s, e = i, i
		}
	}
	for k := s; k <= e; k++ {
		groupOf[k] = len(groups)
	}
	groups = append(groups, group{start: s, end: e})

	// var b strings.Builder
	// b.WriteString("dns grouping: total clients=")
	// b.WriteString(strconv.Itoa(n))
	// b.WriteString(", groups=")
	// b.WriteString(strconv.Itoa(len(groups)))

	// for gi, g := range groups {
	// 	b.WriteString("\n  [")
	// 	b.WriteString(strconv.Itoa(g.start))
	// 	b.WriteString("..")
	// 	b.WriteString(strconv.Itoa(g.end))
	// 	b.WriteString("] gid=")
	// 	b.WriteString(strconv.Itoa(gi))
	// 	b.WriteString(" pid=")
	// 	b.WriteString(strconv.FormatUint(uint64(clients[g.start].policyID), 10))
	// 	b.WriteString(" members: ")

	// 	for i := g.start; i <= g.end; i++ {
	// 		if i > g.start {
	// 			b.WriteString(", ")
	// 		}
	// 		b.WriteString(strconv.Itoa(i))
	// 		b.WriteByte(':')
	// 		b.WriteString(clients[i].Name())
	// 	}
	// }
	// errors.LogDebug(ctx, b.String())

	return groups, groupOf
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return New(ctx, config.(*Config))
	}))
}
