package router

import (
	"context"
	"sync"
	"testing"

	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
)

// Elarni: a core that holds servers with other rules keeps a rule set, with its own DNS, for each
// of them, and moves to a server by one step that names the server, its rules and its DNS
// together (rule_sets.go). These tests hold two sets: the tunnel's own, whose rules send the
// addresses its DNS gives "site.test" to the servers, and "other", whose DNS gives the name
// another address and whose rules send that one to the servers and the first one direct.

// setDNS answers every name with one address and counts what it was asked.
type setDNS struct {
	answer  string
	mu      sync.Mutex
	asked   int
	moved   int
	onMoved func()
}

// PathMoved implements dns.PathMover.
func (d *setDNS) PathMoved() {
	d.mu.Lock()
	d.moved++
	hook := d.onMoved
	d.mu.Unlock()
	if hook != nil {
		hook()
	}
}

// standbyDNS is what setDNS hands out for the checks of a server that stands by.
type standbyDNS struct{ *setDNS }

// Standby implements dns.StandbyClient.
func (d *setDNS) Standby() dns.Client { return standbyDNS{d} }

func (d *setDNS) moves() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.moved
}

func (*setDNS) Type() interface{} { return dns.ClientType() }
func (*setDNS) Start() error      { return nil }
func (*setDNS) Close() error      { return nil }
func (d *setDNS) LookupIP(string, dns.IPOption) ([]net.IP, uint32, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked++
	return []net.IP{net.ParseIP(d.answer)}, 60, nil
}

func (d *setDNS) lookups() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.asked
}

// setRules sends proxied to the balancer "servers" and all else to direct.
func setRules(t *testing.T, proxied, direct string) *Config {
	t.Helper()
	servers, err := geodata.ParseIPRules([]string{proxied})
	common.Must(err)
	return &Config{
		DomainStrategy: Config_IpOnDemand,
		BalancingRule:  []*BalancingRule{{Tag: "servers", OutboundSelector: []string{"none"}}},
		Rule: []*RoutingRule{
			{RuleTag: "servers", Ip: servers, TargetTag: &RoutingRule_BalancingTag{BalancingTag: "servers"}},
			{RuleTag: "rest", Networks: []net.Network{net.Network_TCP}, TargetTag: &RoutingRule_Tag{Tag: direct}},
		},
	}
}

type twoSets struct {
	router     *Router
	own, other *setDNS
}

// newTwoSets starts on the server "a1" under the tunnel's own rules.
func newTwoSets(t *testing.T) *twoSets {
	t.Helper()
	created, err := outbound.New(context.Background(), nil)
	common.Must(err)
	sets := &twoSets{router: new(Router), own: &setDNS{answer: "10.0.0.1"}, other: &setDNS{answer: "192.0.2.1"}}
	common.Must(sets.router.Init(context.Background(), setRules(t, "10.0.0.0/8", "own-direct"), sets.own, created, nil))
	common.Must(sets.router.InstallRuleSet("other", setRules(t, "192.0.2.0/24", "other-direct"), sets.other))
	if _, err := sets.router.Select("servers", "a1", ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sets.router.Close() })
	return sets
}

func siteTest() *routingsession.Context {
	return &routingsession.Context{Outbound: &session.Outbound{Target: net.TCPDestination(net.DomainAddress("site.test"), 443)}}
}

func (s *twoSets) route(t *testing.T) string {
	t.Helper()
	route, err := s.router.PickRoute(siteTest())
	if err != nil {
		t.Fatal(err)
	}
	return route.GetOutboundTag()
}

func TestAMoveToAServerWithOtherRulesRoutesByItsRulesAndItsDNS(t *testing.T) {
	sets := newTwoSets(t)
	if got := sets.route(t); got != "a1" {
		t.Fatalf("under the tunnel's own rules the name went to %q, its server is \"a1\"", got)
	}
	if sets.other.lookups() != 0 {
		t.Fatalf("the DNS of a rule set that is not in use was asked %d times", sets.other.lookups())
	}
	before, _, _, _ := sets.router.Selected()
	seq, err := sets.router.Select("servers", "b1", "other")
	if err != nil {
		t.Fatal(err)
	}
	if seq <= before {
		t.Fatalf("the move has the number %d after %d: each move has a later one", seq, before)
	}
	asked := sets.own.lookups()
	// Its own DNS gives the name the address its own rules send to the servers.
	if got := sets.route(t); got != "b1" {
		t.Fatalf("after the move the name went to %q, the server in use is \"b1\"", got)
	}
	if sets.own.lookups() != asked {
		t.Fatal("after the move the DNS of the rule set that was left was asked")
	}
	if _, set, balancer, member := sets.router.Selected(); set != "other" || balancer != "servers" || member != "b1" {
		t.Fatalf("the router reports %q %q %q, the move was to \"b1\" under \"other\"", set, balancer, member)
	}
	// And back: a way back to a server restores its rules.
	if _, err := sets.router.Select("servers", "a2", ""); err != nil {
		t.Fatal(err)
	}
	if got := sets.route(t); got != "a2" {
		t.Fatalf("back under the tunnel's own rules the name went to %q, the server in use is \"a2\"", got)
	}
}

// A decision that began before a move ends as it began: with the rules, the DNS and the server of
// that moment. One that took the rules of one server and the DNS or the outbound of another would
// send a connection where neither server's rules send it.
func TestADecisionKeepsTheServerRulesAndDNSItBeganWith(t *testing.T) {
	sets := newTwoSets(t)
	began, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	decisionPinned = func() {
		once.Do(func() {
			close(began)
			<-resume
		})
	}
	defer func() { decisionPinned = nil }()
	decided := make(chan string, 1)
	go func() {
		route, err := sets.router.PickRoute(siteTest())
		if err != nil {
			decided <- err.Error()
			return
		}
		decided <- route.GetOutboundTag()
	}()
	<-began
	// To a server with other rules, and on to another server of the first rules.
	if _, err := sets.router.Select("servers", "b1", "other"); err != nil {
		t.Fatal(err)
	}
	if _, err := sets.router.Select("servers", "a2", ""); err != nil {
		t.Fatal(err)
	}
	close(resume)
	if got := <-decided; got != "a1" {
		t.Fatalf("a decision that began on \"a1\" ended on %q", got)
	}
	if sets.other.lookups() != 0 {
		t.Fatal("a decision that began under the tunnel's own rules asked the other rule set's DNS")
	}
	if got := sets.route(t); got != "a2" {
		t.Fatalf("a decision after the moves went to %q, the server in use is \"a2\"", got)
	}
}

// The same inside one rule set: the server is read where the decision begins, not from the
// balancer after the rules matched.
func TestADecisionKeepsItsServerThroughAMoveInsideOneRuleSet(t *testing.T) {
	sets := newTwoSets(t)
	began, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	decisionPinned = func() {
		once.Do(func() {
			close(began)
			<-resume
		})
	}
	defer func() { decisionPinned = nil }()
	decided := make(chan string, 1)
	go func() {
		route, err := sets.router.PickRoute(siteTest())
		if err != nil {
			decided <- err.Error()
			return
		}
		decided <- route.GetOutboundTag()
	}()
	<-began
	// As failover in the core moves today.
	common.Must(sets.router.SetOverrideTarget("servers", "a2"))
	close(resume)
	if got := <-decided; got != "a1" {
		t.Fatalf("a decision that began on \"a1\" ended on %q", got)
	}
	if got := sets.route(t); got != "a2" {
		t.Fatalf("a decision after the move went to %q, the server in use is \"a2\"", got)
	}
	if _, set, _, member := sets.router.Selected(); set != "" || member != "a2" {
		t.Fatalf("the router reports %q under %q, the move was to \"a2\" under the tunnel's own rules", member, set)
	}
}

func TestAMoveThatCannotBeMadeChangesNothing(t *testing.T) {
	sets := newTwoSets(t)
	before, _, _, _ := sets.router.Selected()
	if _, err := sets.router.Select("servers", "b1", "missing"); err == nil {
		t.Fatal("a move to a rule set the router does not hold was made")
	}
	if _, err := sets.router.Select("missing", "b1", "other"); err == nil {
		t.Fatal("a move by a balancer the rule set does not have was made")
	}
	if seq, set, _, member := sets.router.Selected(); seq != before || set != "" || member != "a1" {
		t.Fatalf("after two moves that failed the router reports move %d to %q under %q, it was move %d to \"a1\"", seq, member, set, before)
	}
	if got := sets.route(t); got != "a1" {
		t.Fatalf("after two moves that failed the name went to %q", got)
	}
	if _, err := sets.router.Select("servers", "", "other"); err == nil {
		t.Fatal("a move that names no server was made")
	}
}

// A change of the per-app rules gives every rule set its new rules in one step, and the server in
// use stays in use. A set that cannot be built leaves all of them as they were.
func TestAReloadOfEveryRuleSetKeepsTheServerInUse(t *testing.T) {
	sets := newTwoSets(t)
	if _, err := sets.router.Select("servers", "b1", "other"); err != nil {
		t.Fatal(err)
	}
	moved, _, _, _ := sets.router.Selected()
	// The other set's servers are now reached by the first one's address too.
	wider := setRules(t, "192.0.2.0/24", "other-direct-2")
	everything, err := geodata.ParseIPRules([]string{"10.0.0.0/8"})
	common.Must(err)
	wider.Rule = append([]*RoutingRule{{RuleTag: "added", Ip: everything, TargetTag: &RoutingRule_Tag{Tag: "added"}}}, wider.Rule...)
	broken := setRules(t, "10.0.0.0/8", "own-direct-2")
	broken.Rule[0].TargetTag = &RoutingRule_BalancingTag{BalancingTag: "no-such-balancer"}
	if err := sets.router.ReloadPublishingWithPolicy(broken, map[string]*Config{"other": wider}, nil, nil); err == nil {
		t.Fatal("a reload with a rule set that cannot be built was made")
	}
	if got := sets.route(t); got != "b1" {
		t.Fatalf("after a reload that failed the name went to %q, the server in use is \"b1\"", got)
	}
	if err := sets.router.ReloadPublishingWithPolicy(setRules(t, "10.0.0.0/8", "own-direct-2"), map[string]*Config{"other": wider}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if seq, set, _, member := sets.router.Selected(); set != "other" || member != "b1" || seq != moved {
		t.Fatalf("after the reload the router reports move %d to %q under %q, it was move %d to \"b1\" under \"other\"", seq, member, set, moved)
	}
	if got := sets.route(t); got != "b1" {
		t.Fatalf("after the reload the name went to %q, the server in use is \"b1\"", got)
	}
	// The set that was not in use has its new rules when it is next used.
	if _, err := sets.router.Select("servers", "a1", ""); err != nil {
		t.Fatal(err)
	}
	sets.own.mu.Lock()
	sets.own.answer = "198.51.100.1"
	sets.own.mu.Unlock()
	if got := sets.route(t); got != "own-direct-2" {
		t.Fatalf("under the reloaded own rules an address outside the servers' went to %q", got)
	}
	// A reload names every set the router holds, and no other.
	if err := sets.router.ReloadPublishingWithPolicy(setRules(t, "10.0.0.0/8", "own-direct-3"), nil, nil, nil); err == nil {
		t.Fatal("a reload that left a rule set out was made")
	}
	if err := sets.router.ReloadPublishingWithPolicy(setRules(t, "10.0.0.0/8", "own-direct-3"),
		map[string]*Config{"other": wider, "third": wider}, nil, nil); err == nil {
		t.Fatal("a reload with a rule set the router does not hold was made")
	}
}

// One rule cannot be added to or taken from a router that holds several sets: it would change
// one of them and leave the others without it.
func TestRulesAreNotChangedOneByOneWithSeveralRuleSets(t *testing.T) {
	sets := newTwoSets(t)
	if err := sets.router.RemoveRule("rest"); err == nil {
		t.Fatal("a rule was taken from one of two rule sets")
	}
	if err := sets.router.ReloadRules(setRules(t, "10.0.0.0/8", "own-direct"), true); err == nil {
		t.Fatal("rules were added to one of two rule sets")
	}
	if got := sets.route(t); got != "a1" {
		t.Fatalf("after the refused changes the name went to %q", got)
	}
}

// A flow is pinned once (Pin). A new piece of work on a flow that outlives moves, as each query
// on a DNS connection kept open is, takes what is in use when it comes (Repin).
func TestAPinnedFlowKeepsItsStateAndANewPieceOfWorkTakesTheOneInUse(t *testing.T) {
	sets := newTwoSets(t)
	state := func(ctx context.Context) (string, uint64, dns.Client) {
		pinned, ok := routing.PinnedFromContext(ctx).(routing.Pinned)
		if !ok {
			t.Fatal("the flow was not pinned")
		}
		return pinned.RuleSet(), pinned.Move(), dns.FlowClient(ctx, nil)
	}
	flow := sets.router.Pin(context.Background())
	began, _, _, _ := sets.router.Selected()
	moved, err := sets.router.Select("servers", "b1", "other")
	if err != nil {
		t.Fatal(err)
	}
	if set, move, client := state(sets.router.Pin(flow)); set != "" || move != began || client != dns.Client(sets.own) {
		t.Fatalf("a pinned flow is under %q of move %d with the DNS %p after a move, it began under the tunnel's own rules of move %d", set, move, client, began)
	}
	if set, move, client := state(sets.router.Repin(flow)); set != "other" || move != moved || client != dns.Client(sets.other) {
		t.Fatalf("a new piece of work is under %q of move %d with the DNS %p, in use is \"other\" of move %d", set, move, client, moved)
	}
	// What a rule set sends itself stays with that set.
	own := sets.router.Repin(routing.ContextWithRuleSet(flow, ""))
	if set, move, client := state(own); set != "" || move != began || client != dns.Client(sets.own) {
		t.Fatalf("what the tunnel's own rules send is under %q of move %d with the DNS %p", set, move, client)
	}
}

// The queries a rule set's DNS sends its name servers go by the server that set was last used
// with. Its connections to them, made through the server before, carried the new queries for as
// long as they lived: after a move back from a backup the names were still asked through the
// backup. The DNS is told when that server changes, and only then.
func TestTheDNSOfARuleSetIsToldWhenItsServerChanges(t *testing.T) {
	sets := newTwoSets(t)
	if sets.own.moves() != 1 || sets.other.moves() != 0 {
		t.Fatalf("after the start on \"a1\" the DNS of the tunnel's own rules was told %d times, the other %d times", sets.own.moves(), sets.other.moves())
	}
	move := func(member, set string) {
		t.Helper()
		if _, err := sets.router.Select("servers", member, set); err != nil {
			t.Fatal(err)
		}
	}
	move("a1", "") // the server it has
	if sets.own.moves() != 1 {
		t.Fatal("a move to the server in use was told as a change of server")
	}
	move("a2", "")
	if sets.own.moves() != 2 || sets.other.moves() != 0 {
		t.Fatalf("after a move inside the tunnel's own rules their DNS was told %d times, the other %d times", sets.own.moves(), sets.other.moves())
	}
	move("b1", "other")
	if sets.own.moves() != 2 || sets.other.moves() != 1 {
		t.Fatalf("after the move to the other rule set its DNS was told %d times, the one left %d times", sets.other.moves(), sets.own.moves())
	}
	// Back under the rules left, to the server they were left with: their queries go as they went.
	move("a2", "")
	if sets.own.moves() != 2 || sets.other.moves() != 1 {
		t.Fatalf("a move back to the server a rule set was left with told its DNS (%d) or the other (%d)", sets.own.moves(), sets.other.moves())
	}
	common.Must(sets.router.SetOverrideTarget("servers", "a1"))
	if sets.own.moves() != 3 {
		t.Fatalf("a move by the balancer's override told the DNS %d times in all, want 3", sets.own.moves())
	}
}

// A server that stands by is checked while another is in use: by a connection that goes to it
// under its own rules and resolves by its own DNS, as its traffic will after a move. The check
// moves nothing: the tunnel's flows, and what the rule set of that server sends itself, go as
// they went, and its DNS is told of no change of server.
func TestACheckOfAServerThatStandsByMovesNothing(t *testing.T) {
	sets := newTwoSets(t)
	before, _, _, _ := sets.router.Selected()
	check, err := sets.router.PinTo(context.Background(), "servers", "b1", "other")
	if err != nil {
		t.Fatal(err)
	}
	state, pinned := routing.PinnedFromContext(check).(routing.Pinned)
	if !pinned || state.RuleSet() != "other" {
		t.Fatalf("the check is pinned to %v, want the rule set of the server it checks", routing.PinnedFromContext(check))
	}
	if got := dns.FlowClient(check, nil); got != dns.Client(standbyDNS{sets.other}) {
		t.Fatalf("the check resolves by %v, want the DNS of its server's rule set as it answers for a server that stands by", got)
	}
	// It is routed by the rules of its server, to that server.
	link := siteTest()
	link.Pinned = routing.PinnedFromContext(check)
	route, err := sets.router.PickRoute(link)
	if err != nil || route.GetOutboundTag() != "b1" {
		t.Fatalf("a connection of the check went to %v (%v), its server is \"b1\"", route, err)
	}
	// The dispatcher pins a flow where it enters: the check keeps its own.
	if sets.router.Pin(check) != check {
		t.Fatal("a check that entered the dispatcher was pinned anew, to the server in use")
	}
	if seq, set, _, member := sets.router.Selected(); seq != before || set != "" || member != "a1" {
		t.Fatalf("after the check the router reports the move %d to %q under %q, it was %d to \"a1\"", seq, member, set, before)
	}
	if got := sets.route(t); got != "a1" {
		t.Fatalf("after the check the tunnel's flows went to %q", got)
	}
	if sets.router.Moves() != before || sets.other.moves() != 0 || sets.own.moves() != 1 {
		t.Fatal("a check counted as a move, or the DNS of a rule set was told of a change of server")
	}
	// What the rule set "other" sends itself is not routed to the server a check named.
	itself := sets.router.Repin(routing.ContextWithRuleSet(context.Background(), "other"))
	link = siteTest()
	link.Pinned = routing.PinnedFromContext(itself)
	if route, err := sets.router.PickRoute(link); err == nil && route.GetOutboundTag() == "b1" {
		t.Fatal("what a rule set sends itself went to the server a check named")
	}
	// The server in use is checked the same way, under the tunnel's own rules.
	check, err = sets.router.PinTo(context.Background(), "servers", "a1", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := dns.FlowClient(check, nil); got != dns.Client(standbyDNS{sets.own}) {
		t.Fatalf("the check of the server in use resolves by %v", got)
	}
	for _, wrong := range [][3]string{{"servers", "b1", "missing"}, {"missing", "b1", "other"}, {"servers", "", "other"}} {
		if _, err := sets.router.PinTo(context.Background(), wrong[0], wrong[1], wrong[2]); err == nil {
			t.Errorf("a check was pinned to the balancer %q, the server %q and the rule set %q", wrong[0], wrong[1], wrong[2])
		}
	}
}

// Regression for Round 1 Finding #5: Router.Select and Router.SetOverrideTarget must invoke
// dns.PathMover.PathMoved() strictly outside r.mu so slow retirement or re-entrant router reads/writes
// cannot stall or deadlock router mutations.
func TestPathMovedRunsOutsideRouterMutex(t *testing.T) {
	sets := newTwoSets(t)

	calls := 0
	sets.own.onMoved = func() {
		calls++
		if !sets.router.mu.TryLock() {
			t.Errorf("call %d: PathMoved() invoked while r.mu was held", calls)
			return
		}
		sets.router.mu.Unlock()
		// Re-entering a read/mutation path must also succeed without deadlock.
		_, _, _, _ = sets.router.Selected()
	}

	if _, err := sets.router.Select("servers", "a2", ""); err != nil {
		t.Fatalf("Select(a2) failed: %v", err)
	}
	if calls != 1 {
		t.Fatalf("Select did not invoke PathMoved(): calls=%d, want 1", calls)
	}

	if err := sets.router.SetOverrideTarget("servers", "a1"); err != nil {
		t.Fatalf("SetOverrideTarget(a1) failed: %v", err)
	}
	if calls != 2 {
		t.Fatalf("SetOverrideTarget did not invoke PathMoved(): calls=%d, want 2", calls)
	}
}
