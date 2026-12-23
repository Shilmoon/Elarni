package router

import (
	"context"
	"fmt"
	"strconv"
	"testing"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	routingsession "github.com/xtls/xray-core/features/routing/session"
)

// Elarni: every process rule looked the process up again, and on Windows each lookup scans every
// TCP row of the host (about 1.2 us a row). Per-app targets compile to one rule per target, so a
// connection with four targets paid four scans, about 40 ms with 8000 rows.
func TestProcessRulesOfOneRoutingDecisionShareOneLookup(t *testing.T) {
	calls := 0
	previous := lookupProcess
	lookupProcess = func(network, srcIP string, srcPort uint16, dstIP string, dstPort uint16) (int, string, string, error) {
		calls++
		return 4242, "browser", "c:/apps/browser.exe", nil
	}
	t.Cleanup(func() { lookupProcess = previous })

	matchers := []*ProcessNameMatcher{
		NewProcessNameMatcher([]string{"game.exe"}),
		NewProcessNameMatcher([]string{"telegram"}),
		NewProcessNameMatcher([]string{"steam"}),
		NewProcessNameMatcher([]string{"browser"}),
	}
	connection := func() *routingsession.Context {
		return &routingsession.Context{
			Inbound:  &session.Inbound{Source: net.TCPDestination(net.LocalHostIP, 50000)},
			Outbound: &session.Outbound{Target: net.TCPDestination(net.ParseAddress("1.2.3.10"), 443)},
		}
	}

	ctx := connection()
	var matched []bool
	for _, m := range matchers {
		matched = append(matched, m.Apply(ctx))
	}
	if calls != 1 {
		t.Fatalf("%d lookups for one routing decision, want 1", calls)
	}
	if matched[0] || matched[1] || matched[2] || !matched[3] {
		t.Fatalf("matches %v, want only the last rule", matched)
	}
	// A new connection is a new socket and may belong to another process.
	matchers[0].Apply(connection())
	if calls != 2 {
		t.Fatalf("%d lookups after a second connection, want 2", calls)
	}
}

// The first pass of a sniffed connection hides the dialed address from the IP rules. A process rule
// in that pass still needs the socket's own tuple, and the one lookup of the connection.
func TestProcessRulesSeeTheSocketInTheNameFirstPass(t *testing.T) {
	calls, seen := 0, ""
	previous := lookupProcess
	lookupProcess = func(network, srcIP string, srcPort uint16, dstIP string, dstPort uint16) (int, string, string, error) {
		calls++
		seen = fmt.Sprint(dstIP, ":", dstPort)
		return 4242, "browser", "c:/apps/browser.exe", nil
	}
	t.Cleanup(func() { lookupProcess = previous })

	destination := net.TCPDestination(net.ParseAddress("1.2.3.10"), 443)
	ctx := &routingsession.Context{
		Inbound: &session.Inbound{Source: net.TCPDestination(net.LocalHostIP, 50000)},
		Outbound: &session.Outbound{Target: destination, OriginalTarget: destination,
			RouteTarget: net.TCPDestination(net.DomainAddress("site.test"), 443)},
	}
	matcher := NewProcessNameMatcher([]string{"browser"})
	if !matcher.Apply(nameOnlyContext{ctx}) || !matcher.Apply(ctx) {
		t.Fatal("the process rule did not match in both passes")
	}
	if calls != 1 || seen != "1.2.3.10:443" {
		t.Fatalf("%d lookups, the last for %s; want 1 for 1.2.3.10:443", calls, seen)
	}
}

type quietHandler struct{}

func (quietHandler) Handle(log.Message)     {}
func (quietHandler) Severity() log.Severity { return log.Severity_Unknown }

// Routing a connection whose process lookup fails, with the core's log off and the app's log tap at
// its default warning level, through the per-app rules of three targets.
func BenchmarkProcessRulesOfAFailedLookup(b *testing.B) {
	previous := lookupProcess
	lookupProcess = func(string, string, uint16, string, uint16) (int, string, string, error) {
		return 0, "", "", errors.New("failed to find the process")
	}
	log.RegisterHandler(quietHandler{})
	kept := 0
	log.SetTap(func(m log.Message) { kept += len(fmt.Sprint(m.(*log.GeneralMessage).Content)) }, func() log.Severity { return log.Severity_Warning })
	b.Cleanup(func() {
		lookupProcess = previous
		log.SetTap(nil, nil)
		log.RegisterHandler(log.NewLogger(log.CreateStdoutLogWriter()))
	})
	matchers := []*ProcessNameMatcher{
		NewProcessNameMatcher([]string{"game.exe"}),
		NewProcessNameMatcher([]string{"telegram"}),
		NewProcessNameMatcher([]string{"browser"}),
	}
	b.ReportAllocs()
	for b.Loop() {
		ctx := &routingsession.Context{
			Inbound:  &session.Inbound{Source: net.TCPDestination(net.LocalHostIP, 50000)},
			Outbound: &session.Outbound{Target: net.TCPDestination(net.ParseAddress("1.2.3.10"), 443)},
		}
		for _, m := range matchers {
			m.Apply(ctx)
		}
	}
}

// Android's TUN asks for a flow's owner as the flow arrives: process rules go by that answer, also for a
// flow whose owner it did not find, and never by a lookup of their own, which would be another socket's.
func TestProcessRulesTakeTheOwnerThatCameWithTheFlow(t *testing.T) {
	previous := lookupProcess
	lookupProcess = func(string, string, uint16, string, uint16) (int, string, string, error) {
		t.Error("the flow's owner was looked up again")
		return 0, "", "", nil
	}
	t.Cleanup(func() { lookupProcess = previous })
	for uid, rule := range map[int]string{10123: "10123", -1: "-1"} {
		ctx := &routingsession.Context{
			Inbound: &session.Inbound{Source: net.UDPDestination(net.LocalHostIP, 50000),
				Owner: net.NewSocketOwner(func() (int, string, string, error) { return uid, strconv.Itoa(uid), "", nil })},
			Outbound: &session.Outbound{Target: net.UDPDestination(net.ParseAddress("1.2.3.10"), 443)},
		}
		for _, name := range []string{"10123", "-1"} {
			if got := NewProcessNameMatcher([]string{name}).Apply(ctx); got != (name == rule) {
				t.Errorf("rule %s matched the flow of %d: %v", name, uid, got)
			}
		}
	}
}

// Android's TUN looks up each new flow's owner as it arrives only while routing has
// process rules: without per-app rules nothing asks, and lookups cost a Binder call.
func TestRouterHoldsTheSocketOwnerPrefetchWhileItHasProcessRules(t *testing.T) {
	perApp := &Config{Rule: []*RoutingRule{
		{Process: []string{"10123"}, TargetTag: &RoutingRule_Tag{Tag: "proxy"}, RuleTag: "app"},
		{PortList: &net.PortList{Range: []*net.PortRange{{From: 53, To: 53}}}, TargetTag: &RoutingRule_Tag{Tag: "dns"}, RuleTag: "dns"},
	}}
	r := new(Router)
	if err := r.Init(context.Background(), perApp, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if !net.SocketOwnerPrefetchWanted() {
		t.Fatal("prefetch off with a process rule")
	}
	if err := r.RemoveRule("app"); err != nil {
		t.Fatal(err)
	}
	if net.SocketOwnerPrefetchWanted() {
		t.Fatal("prefetch still on after the process rule was removed")
	}
	if err := r.ReloadRules(perApp, false); err != nil || !net.SocketOwnerPrefetchWanted() {
		t.Fatalf("prefetch off after reloading the process rule: %v", err)
	}
	r.Close()
	if net.SocketOwnerPrefetchWanted() {
		t.Fatal("prefetch still on after the router closed")
	}
}

// Elarni: the DNS outbound's IPv6 check keeps an address for an asker only when a rule that
// matches its program routed it. A catch-all routes every program alike, the system resolver too,
// and does not tell the route of one program.
func TestARouteTellsWhetherARuleWithAProcessConditionTookIt(t *testing.T) {
	owner := "listed"
	previous := lookupProcess
	lookupProcess = func(string, string, uint16, string, uint16) (int, string, string, error) {
		return 4242, owner, "/apps/" + owner, nil
	}
	t.Cleanup(func() { lookupProcess = previous })
	r := new(Router)
	if err := r.Init(context.Background(), &Config{Rule: []*RoutingRule{
		{InboundTag: []string{"tun"}, Process: []string{"listed"}, TargetTag: &RoutingRule_Tag{Tag: "direct"}, RuleTag: "listed"},
		{InboundTag: []string{"tun"}, TargetTag: &RoutingRule_Tag{Tag: "direct"}, RuleTag: "other"},
	}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	for _, c := range []struct {
		owner string
		want  bool
	}{{"listed", true}, {"resolver", false}} {
		owner = c.owner
		route, err := r.PickRoute(&routingsession.Context{
			Inbound:  &session.Inbound{Tag: "tun", Source: net.UDPDestination(net.LocalHostIP, 50000)},
			Outbound: &session.Outbound{Target: net.TCPDestination(net.ParseAddress("2a00:1450:4001::7"), 443)},
		})
		if err != nil {
			t.Fatal(err)
		}
		matched, ok := route.(interface{ MatchedProcess() bool })
		if !ok || matched.MatchedProcess() != c.want || route.GetOutboundTag() != "direct" {
			t.Errorf("%s: the route to %s was taken by a process rule: %t, want %t", c.owner, route.GetOutboundTag(), ok && matched.MatchedProcess(), c.want)
		}
	}
}

// Elarni: the DNS outbound's IPv6 check looks up the owner of a query's socket only while routing
// has rules that match programs, and per-app rules come and go with reloads.
func TestTheRouterTellsWhetherItHasProcessRules(t *testing.T) {
	perApp := &Config{Rule: []*RoutingRule{
		{Process: []string{"listed"}, TargetTag: &RoutingRule_Tag{Tag: "direct"}, RuleTag: "app"},
		{PortList: &net.PortList{Range: []*net.PortRange{{From: 53, To: 53}}}, TargetTag: &RoutingRule_Tag{Tag: "dns"}, RuleTag: "dns"},
	}}
	plain := &Config{Rule: []*RoutingRule{
		{PortList: &net.PortList{Range: []*net.PortRange{{From: 53, To: 53}}}, TargetTag: &RoutingRule_Tag{Tag: "dns"}, RuleTag: "dns"},
	}}
	r := new(Router)
	if r.HasProcessRules() {
		t.Fatal("a router without rules has process rules")
	}
	if err := r.Init(context.Background(), plain, nil, nil, nil); err != nil || r.HasProcessRules() {
		t.Fatalf("without per-app rules: process rules %t, %v", r.HasProcessRules(), err)
	}
	t.Cleanup(func() { r.Close() })
	if err := r.ReloadRules(perApp, false); err != nil || !r.HasProcessRules() {
		t.Fatalf("after reloading per-app rules: process rules %t, %v", r.HasProcessRules(), err)
	}
	if err := r.RemoveRule("app"); err != nil || r.HasProcessRules() {
		t.Fatalf("after removing the per-app rule: process rules %t, %v", r.HasProcessRules(), err)
	}
	if err := r.ReloadRules(perApp, false); err != nil || !r.HasProcessRules() {
		t.Fatalf("after reloading per-app rules again: process rules %t, %v", r.HasProcessRules(), err)
	}
	if err := r.ReloadRules(plain, false); err != nil || r.HasProcessRules() {
		t.Fatalf("after reloading without per-app rules: process rules %t, %v", r.HasProcessRules(), err)
	}
}
