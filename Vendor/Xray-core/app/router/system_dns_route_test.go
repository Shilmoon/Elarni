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
