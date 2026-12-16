package router

import (
	"context"
	"sync/atomic"
	"testing"

	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"golang.org/x/net/dns/dnsmessage"
)

// lanResolver stands for the network's resolver: it answers the names under internal.lan, one of
// them with an address other sites share.
type lanResolver struct{ asked atomic.Int32 }

func (r *lanResolver) Exchange(_ context.Context, query []byte) ([]byte, error) {
	r.asked.Add(1)
	var msg dnsmessage.Message
	common.Must(msg.Unpack(query))
	q := msg.Questions[0]
	msg.Response = true
	address := map[string][4]byte{"git.internal.lan.": {10, 1, 0, 1}, "shared.internal.lan.": {203, 0, 113, 9}}[q.Name.String()]
	if q.Type == dnsmessage.TypeA && address != [4]byte{} {
		msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: address}}}
	} else {
		msg.RCode = dnsmessage.RCodeNameError
	}
	return msg.Pack()
}

// Elarni, row 13: an answer of System DNS routes nothing by itself. A connection to a listed name
// goes where the profile's rules send its address, the profile's catch-all without a rule for it,
// never Direct for having been answered by the network; a connection to the same address under
// another name, or by address, is routed by the profile alone; and the lookup adds no rule.
func TestASystemDNSAnswerIsRoutedByTheProfileAlone(t *testing.T) {
	network := &lanResolver{}
	t.Cleanup(dns.SetSystemResolver(network))
	resolver, err := appdns.New(context.Background(), &appdns.Config{SystemLookup: &appdns.Config_SystemLookup{Domains: []string{"*.internal.lan"}}})
	common.Must(err)
	common.Must(resolver.Start())
	t.Cleanup(func() { resolver.Close() })

	lan, err := geodata.ParseIPRules([]string{"10.0.0.0/8"})
	common.Must(err)
	all := []net.Network{net.Network_TCP, net.Network_UDP}
	catchAll := &RoutingRule{TargetTag: &RoutingRule_Tag{Tag: "proxy"}, Networks: all, Fallback: true}
	withLAN := []*RoutingRule{{TargetTag: &RoutingRule_Tag{Tag: "lan"}, Ip: lan}, catchAll}
	domain := func(name string) *session.Outbound {
		return &session.Outbound{Target: net.TCPDestination(net.DomainAddress(name), 443)}
	}
	sniffed := func(ip, name string) *session.Outbound {
		return &session.Outbound{Target: net.TCPDestination(net.ParseAddress(ip), 443), RouteTarget: net.TCPDestination(net.DomainAddress(name), 443)}
	}
	for _, test := range []struct {
		name     string
		rules    []*RoutingRule
		outbound *session.Outbound
		tag      string
	}{
		{"a listed name without a rule for its address takes the profile's catch-all", []*RoutingRule{catchAll}, domain("git.internal.lan"), "proxy"},
		{"a listed name with the profile's own rule for its address takes that rule", withLAN, domain("git.internal.lan"), "lan"},
		{"a shared address answered by System DNS stays on the profile's route", withLAN, domain("shared.internal.lan"), "proxy"},
		{"another site at the shared address is routed by the profile alone", withLAN, sniffed("203.0.113.9", "unrelated.example"), "proxy"},
		{"the shared address itself is routed by the profile alone", withLAN, &session.Outbound{Target: net.TCPDestination(net.ParseAddress("203.0.113.9"), 443)}, "proxy"},
	} {
		r := new(Router)
		common.Must(r.Init(context.Background(), &Config{DomainStrategy: Config_IpIfNonMatch, Rule: test.rules}, resolver, nil, nil))
		before := len(r.ListRule())
		route, err := r.PickRoute(&routingsession.Context{Outbound: test.outbound})
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if tag := route.GetOutboundTag(); tag != test.tag {
			t.Errorf("%s: outbound %s, want %s", test.name, tag, test.tag)
		}
		if after := len(r.ListRule()); after != before {
			t.Errorf("%s: the router had %d rules and has %d after the lookup", test.name, before, after)
		}
	}
	if network.asked.Load() == 0 {
		t.Fatal("System DNS was never asked: the test routed nothing it answered")
	}
}

type recordingContextDNS struct {
	answers      map[string][]net.IP
	ctxLookups   atomic.Int32
	plainLookups atomic.Int32
	skipSystemOK atomic.Bool
}

func (*recordingContextDNS) Type() interface{} { return dns.ClientType() }
func (*recordingContextDNS) Start() error      { return nil }
func (*recordingContextDNS) Close() error      { return nil }

func (d *recordingContextDNS) LookupIP(domain string, _ dns.IPOption) ([]net.IP, uint32, error) {
	d.plainLookups.Add(1)
	if ips, ok := d.answers[domain]; ok {
		return ips, 60, nil
	}
	return nil, 0, dns.ErrEmptyResponse
}

func (d *recordingContextDNS) LookupIPContext(ctx context.Context, domain string, _ dns.IPOption) ([]net.IP, uint32, error) {
	d.ctxLookups.Add(1)
	if routing.SkipSystemDNSFromContext(ctx) {
		d.skipSystemOK.Store(true)
	}
	if ips, ok := d.answers[domain]; ok {
		return ips, 60, nil
	}
	return nil, 0, dns.ErrEmptyResponse
}

// PR 21 (F6): verifies AsIs, IPIfNonMatch, and IPOnDemand preliminary lookup behavior under
// policy routing (using protected primary remote resolver without local system DNS) and verifies
// a known original destination IP + sniffed name (routeOnly) never resolves the sniffed name.
func TestPolicyDomainStrategiesAndSniffedRouteOnly(t *testing.T) {
	ipRuleSet, err := geodata.ParseIPRules([]string{"203.0.113.0/24"})
	common.Must(err)
	domRule, err := geodata.ParseDomainRule("full:named.example", geodata.Domain_Full)
	common.Must(err)
	allNets := []net.Network{net.Network_TCP, net.Network_UDP}

	newPolicyRouter := func(strategy Config_DomainStrategy, client dns.Client, rules []*RoutingRule) *Router {
		r := new(Router)
		common.Must(r.Init(context.Background(), &Config{
			DomainStrategy: strategy,
			Rule:           rules,
		}, client, nil, nil))
		common.Must2(r.InstallPolicyGroups(PolicyConfig{
			Revision: 1,
			BlockTag: "elarni-policy-block",
		}))
		return r
	}

	rules := []*RoutingRule{
		{TargetTag: &RoutingRule_Tag{Tag: "ip-exit"}, Ip: ipRuleSet},
		{TargetTag: &RoutingRule_Tag{Tag: "domain-exit"}, Domain: []*geodata.DomainRule{domRule}},
		{TargetTag: &RoutingRule_Tag{Tag: "proxy"}, Networks: allNets, Fallback: true},
	}

	// 1. AsIs: never resolves domain names; named.example matches domain-exit, ip-only.example hits fallback.
	dnsAsIs := &recordingContextDNS{answers: map[string][]net.IP{"ip-only.example": {net.ParseIP("203.0.113.5")}}}
	rAsIs := newPolicyRouter(Config_AsIs, dnsAsIs, rules)
	route, err := rAsIs.PickRoute(&routingsession.Context{
		Outbound: &session.Outbound{Target: net.TCPDestination(net.DomainAddress("ip-only.example"), 443)},
	})
	common.Must(err)
	if route.GetOutboundTag() != "proxy" || dnsAsIs.ctxLookups.Load() != 0 || dnsAsIs.plainLookups.Load() != 0 {
		t.Fatalf("AsIs: tag=%s ctx=%d plain=%d, want proxy with 0 lookups", route.GetOutboundTag(), dnsAsIs.ctxLookups.Load(), dnsAsIs.plainLookups.Load())
	}

	// 2. IPIfNonMatch: domain match skips DNS; non-matching domain does preliminary lookup with SkipSystemDNS.
	dnsIfNon := &recordingContextDNS{answers: map[string][]net.IP{
		"named.example":   {net.ParseIP("203.0.113.9")},
		"ip-only.example": {net.ParseIP("203.0.113.5")},
	}}
	rIfNon := newPolicyRouter(Config_IpIfNonMatch, dnsIfNon, rules)
	route, err = rIfNon.PickRoute(&routingsession.Context{
		Outbound: &session.Outbound{Target: net.TCPDestination(net.DomainAddress("named.example"), 443)},
	})
	common.Must(err)
	if route.GetOutboundTag() != "domain-exit" || dnsIfNon.ctxLookups.Load() != 0 {
		t.Fatalf("IPIfNonMatch domain match: tag=%s ctx=%d, want domain-exit with 0 lookups", route.GetOutboundTag(), dnsIfNon.ctxLookups.Load())
	}
	route, err = rIfNon.PickRoute(&routingsession.Context{
		Outbound: &session.Outbound{Target: net.TCPDestination(net.DomainAddress("ip-only.example"), 443)},
	})
	common.Must(err)
	if route.GetOutboundTag() != "ip-exit" || dnsIfNon.ctxLookups.Load() != 1 || dnsIfNon.plainLookups.Load() != 0 || !dnsIfNon.skipSystemOK.Load() {
		t.Fatalf("IPIfNonMatch preliminary lookup: tag=%s ctx=%d plain=%d skipSys=%v", route.GetOutboundTag(), dnsIfNon.ctxLookups.Load(), dnsIfNon.plainLookups.Load(), dnsIfNon.skipSystemOK.Load())
	}

	// 3. IPOnDemand: IP rule precedes domain rule and triggers protected preliminary lookup with SkipSystemDNS.
	dnsOnDemand := &recordingContextDNS{answers: map[string][]net.IP{
		"named.example": {net.ParseIP("203.0.113.9")},
	}}
	rOnDemand := newPolicyRouter(Config_IpOnDemand, dnsOnDemand, rules)
	route, err = rOnDemand.PickRoute(&routingsession.Context{
		Outbound: &session.Outbound{Target: net.TCPDestination(net.DomainAddress("named.example"), 443)},
	})
	common.Must(err)
	if route.GetOutboundTag() != "ip-exit" || dnsOnDemand.ctxLookups.Load() != 1 || !dnsOnDemand.skipSystemOK.Load() {
		t.Fatalf("IPOnDemand preliminary lookup: tag=%s ctx=%d skipSys=%v", route.GetOutboundTag(), dnsOnDemand.ctxLookups.Load(), dnsOnDemand.skipSystemOK.Load())
	}

	// 4. Real destination IP + sniffed name (routeOnly): NEVER resolves sniffed decoy name via DNS.
	for _, strat := range []Config_DomainStrategy{Config_IpIfNonMatch, Config_IpOnDemand} {
		dnsSniff := &recordingContextDNS{answers: map[string][]net.IP{
			"decoy.example": {net.ParseIP("203.0.113.99")},
		}}
		rSniff := newPolicyRouter(strat, dnsSniff, rules)
		route, err = rSniff.PickRoute(&routingsession.Context{
			Outbound: &session.Outbound{
				Target:      net.TCPDestination(net.ParseAddress("198.51.100.42"), 443),
				RouteTarget: net.TCPDestination(net.DomainAddress("decoy.example"), 443),
			},
		})
		common.Must(err)
		if route.GetOutboundTag() != "proxy" || dnsSniff.ctxLookups.Load() != 0 || dnsSniff.plainLookups.Load() != 0 {
			t.Fatalf("strategy %v sniffed decoy resolved DNS: tag=%s ctx=%d plain=%d", strat, route.GetOutboundTag(), dnsSniff.ctxLookups.Load(), dnsSniff.plainLookups.Load())
		}
	}
}
