package router

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	featoutbound "github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type recordingOutboundHandler struct {
	tag      string
	arrivals chan string
	hits     *atomic.Int64
}

var _ featoutbound.Handler = (*recordingOutboundHandler)(nil)

func (h *recordingOutboundHandler) Tag() string { return h.tag }
func (h *recordingOutboundHandler) Dispatch(_ context.Context, link *transport.Link) {
	if h.hits != nil {
		h.hits.Add(1)
	}
	if h.arrivals != nil {
		h.arrivals <- h.tag
	}
	common.Interrupt(link.Reader)
	common.Close(link.Writer)
}
func (*recordingOutboundHandler) Start() error                         { return nil }
func (*recordingOutboundHandler) Close() error                         { return nil }
func (*recordingOutboundHandler) SenderSettings() *serial.TypedMessage { return nil }
func (*recordingOutboundHandler) ProxySettings() *serial.TypedMessage  { return nil }

type blockingFirstRead struct {
	buf.TimeoutReader
	once    sync.Once
	asked   chan struct{}
	release chan struct{}
}

func (r *blockingFirstRead) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	r.once.Do(func() { close(r.asked) })
	<-r.release
	return r.TimeoutReader.ReadMultiBufferTimeout(timeout)
}
func (r *blockingFirstRead) ReadMultiBuffer() (buf.MultiBuffer, error) {
	r.once.Do(func() { close(r.asked) })
	<-r.release
	return r.TimeoutReader.ReadMultiBuffer()
}

func domainContext(host string, pinned any) *routingsession.Context {
	return &routingsession.Context{
		Outbound: &session.Outbound{Target: net.TCPDestination(net.DomainAddress(host), 443)},
		Pinned:   pinned,
	}
}

func policySetConfig(t *testing.T, proxiedCIDR, direct string, extraGroups ...string) *Config {
	t.Helper()
	serversIP, err := geodata.ParseIPRules([]string{proxiedCIDR})
	common.Must(err)
	groups := append([]string{"g1", "g2"}, extraGroups...)
	balancers := []*BalancingRule{{Tag: "servers", OutboundSelector: []string{"none"}}}
	rules := make([]*RoutingRule, 0, len(groups)+2)
	for _, group := range groups {
		dom, err := geodata.ParseDomainRules([]string{group + ".test"}, geodata.Domain_Full)
		common.Must(err)
		balancers = append(balancers, &BalancingRule{Tag: group, OutboundSelector: []string{"none"}})
		rules = append(rules, &RoutingRule{
			RuleTag:   "rule-" + group,
			Domain:    dom,
			TargetTag: &RoutingRule_BalancingTag{BalancingTag: group},
		})
	}
	rules = append(rules,
		&RoutingRule{RuleTag: "servers", Ip: serversIP, TargetTag: &RoutingRule_BalancingTag{BalancingTag: "servers"}},
		&RoutingRule{RuleTag: "rest", Networks: []net.Network{net.Network_TCP}, TargetTag: &RoutingRule_Tag{Tag: direct}},
	)
	return &Config{DomainStrategy: Config_IpOnDemand, BalancingRule: balancers, Rule: rules}
}

func newPolicyRouter(t *testing.T, withSecondSet bool, extraGroups ...string) (*Router, *setDNS, *setDNS) {
	t.Helper()
	ohm, err := outbound.New(context.Background(), nil)
	common.Must(err)
	for _, tag := range []string{"elarni-policy-block", "a1", "a2", "b1", "b2", "m0", "m1", "m2", "m3", "m4", "m5", "k0", "k1", "k2", "k3", "k4", "z1"} {
		common.Must(ohm.AddHandler(context.Background(), &recordingOutboundHandler{tag: tag}))
	}
	own, other := &setDNS{answer: "10.0.0.1"}, &setDNS{answer: "192.0.2.1"}
	r := new(Router)
	common.Must(r.Init(context.Background(), policySetConfig(t, "10.0.0.0/8", "own-direct", extraGroups...), own, ohm, nil))
	if withSecondSet {
		common.Must(r.InstallRuleSet("other", policySetConfig(t, "192.0.2.0/24", "other-direct", extraGroups...), other))
	}
	t.Cleanup(func() { _ = r.Close() })
	return r, own, other
}

func assertRoutes(t *testing.T, r *Router, pinned any, want map[string]string) {
	t.Helper()
	for host, wantTag := range want {
		route, err := r.PickRoute(domainContext(host, pinned))
		if err != nil || route.GetOutboundTag() != wantTag {
			t.Fatalf("PickRoute(%s) = (%v, %v), want %q", host, route, err, wantTag)
		}
	}
}

func pauseOneDecision(t *testing.T, r *Router, host string) (began <-chan struct{}, release func(), done <-chan routing.Route) {
	t.Helper()
	b, rel := make(chan struct{}), make(chan struct{})
	var once sync.Once
	decisionPinned = func() {
		once.Do(func() { close(b); <-rel })
	}
	t.Cleanup(func() { decisionPinned = nil })
	res := make(chan routing.Route, 1)
	go func() {
		route, err := r.PickRoute(domainContext(host, nil))
		if err != nil {
			t.Errorf("paused PickRoute(%s) failed: %v", host, err)
			res <- nil
			return
		}
		res <- route
	}()
	return b, func() { close(rel) }, res
}

func TestPolicyOnlySessionGetsNonNilPinAndKeepsPinnedChoiceThroughSwitch(t *testing.T) {
	r, own, _ := newPolicyRouter(t, false)
	if r.Snapshot() != nil || routing.PinnedFromContext(r.Pin(context.Background())) != nil ||
		routing.PinnedFromContext(r.Repin(context.Background())) != nil {
		t.Fatal("legacy router without moves or policy groups must not attach a pin")
	}

	snap, err := r.InstallPolicyGroups(PolicyConfig{
		Revision: 42, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{
			{Balancer: "g1", Member: "m1", Members: []string{"m1", "m2"}},
			{Balancer: "g2", Member: "k1", Members: []string{"k1", "k2"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !snap.HasPolicies() || snap.ManifestRevision() != 42 ||
		r.Moves() != 0 || r.Moves() != 0 || r.PolicySequence() != 1 || r.RouteGeneration() != 1 {
		t.Fatalf("unexpected initial policy snapshot: rev=%d moves=%d pol=%d route=%d",
			snap.ManifestRevision(), r.Moves(), r.PolicySequence(), r.RouteGeneration())
	}
	if seq, set, bal, mem := r.Selected(); seq != 0 || set != "" || bal != "" || mem != "" {
		t.Fatalf("policy-only Selected() = (%d, %q, %q, %q), want zero", seq, set, bal, mem)
	}

	flow := r.Pin(context.Background())
	pinned := routing.PolicyPinnedFromContext(flow)
	if pinned == nil || pinned.Move() != 0 || pinned.PolicySequence() != 1 || pinned.RouteGeneration() != 1 || pinned.RuleSet() != "" {
		t.Fatalf("unexpected policy-only Pin: %+v", pinned)
	}
	if routing.PolicyPinnedFromContext(r.Repin(context.Background())) == nil {
		t.Fatal("policy-only Repin returned nil pin")
	}

	began, release, decided := pauseOneDecision(t, r, "g1.test")
	<-began
	after, err := r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: "g1", Member: "m2"}})
	if err != nil {
		t.Fatal(err)
	}
	if after.RecoverySequence() != 0 || after.PolicySequence() != 2 || after.RouteGeneration() != 2 {
		t.Fatalf("unexpected counters after G1 switch: rec=%d pol=%d route=%d",
			after.RecoverySequence(), after.PolicySequence(), after.RouteGeneration())
	}
	release()

	paused := (<-decided).(routing.PolicyRoute)
	if paused.GetOutboundTag() != "m1" || paused.PolicyGroup() != "g1" || paused.GroupGeneration() != 1 || paused.RouteGeneration() != 1 {
		t.Fatalf("paused dispatch got tag=%q group=%q gen=%d route=%d, want m1/g1/1/1",
			paused.GetOutboundTag(), paused.PolicyGroup(), paused.GroupGeneration(), paused.RouteGeneration())
	}
	if r.Pin(flow) != flow {
		t.Fatal("Pin replaced an already pinned policy-only flow")
	}
	assertRoutes(t, r, routing.PinnedFromContext(flow), map[string]string{"g1.test": "m1", "g2.test": "k1"})
	assertRoutes(t, r, routing.PinnedFromContext(r.Repin(flow)), map[string]string{"g1.test": "m2", "g2.test": "k1"})
	if r.Moves() != 0 || own.moves() != 0 {
		t.Fatalf("policy-only switches touched recovery/DNS: moves=%d dns=%d", r.Moves(), own.moves())
	}
}

func TestFiveSwitchesOfG1LeaveRecoverySequenceG2AndDNSUntouched(t *testing.T) {
	r, own, other := newPolicyRouter(t, true)
	common.Must2(r.InstallPolicyGroups(PolicyConfig{
		Revision: 7, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{
			{Balancer: "g1", Member: "m0", Members: []string{"m0", "m1", "m2", "m3", "m4", "m5"}},
			{Balancer: "g2", Member: "k0", Members: []string{"k0", "k1"}},
		},
	}))

	checkFive := func(phase string, wantRec uint64, wantOwn, wantOther int) {
		t.Helper()
		g1Start, _ := r.GroupGeneration("g1")
		g2Start, _ := r.GroupGeneration("g2")
		polStart, routeStart := r.PolicySequence(), r.RouteGeneration()
		for i, target := range []string{"m1", "m2", "m3", "m4", "m5"} {
			snap, err := r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: "g1", Member: target}})
			if err != nil {
				t.Fatalf("%s switch %d: %v", phase, i+1, err)
			}
			step := uint64(i + 1)
			g1Gen, _ := snap.GroupGeneration("g1")
			g2Gen, _ := snap.GroupGeneration("g2")
			if r.Moves() != wantRec || snap.RecoverySequence() != wantRec || g1Gen != g1Start+step ||
				g2Gen != g2Start || snap.PolicySequence() != polStart+step || snap.RouteGeneration() != routeStart+step ||
				own.moves() != wantOwn || other.moves() != wantOther {
				t.Fatalf("%s switch %d: rec=%d g1=%d g2=%d pol=%d route=%d dns=%d/%d",
					phase, i+1, r.Moves(), g1Gen, g2Gen, snap.PolicySequence(), snap.RouteGeneration(), own.moves(), other.moves())
			}
		}
		// Idempotent re-selection advances nothing; AdvancePolicySequence advances policySequence alone.
		g1Now, _ := r.GroupGeneration("g1")
		polNow, routeNow := r.PolicySequence(), r.RouteGeneration()
		common.Must2(r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: "g1", Member: "m5"}}))
		if g1After, _ := r.GroupGeneration("g1"); g1After != g1Now || r.PolicySequence() != polNow || r.RouteGeneration() != routeNow {
			t.Fatalf("%s: idempotent re-selection advanced counters", phase)
		}
		common.Must2(r.AdvancePolicySequence())
		if g1After, _ := r.GroupGeneration("g1"); g1After != g1Now || r.PolicySequence() != polNow+1 || r.RouteGeneration() != routeNow || r.Moves() != wantRec {
			t.Fatalf("%s: AdvancePolicySequence touched wrong counters", phase)
		}
	}

	checkFive("policy-only", 0, 0, 0)
	if seq, err := r.Select("servers", "a1", ""); err != nil || seq != 1 || own.moves() != 1 {
		t.Fatalf("Select a1: seq=%d err=%v ownMoves=%d", seq, err, own.moves())
	}
	common.Must2(r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: "g1", Member: "m0"}}))
	checkFive("with-recovery", 1, 1, 0)
}

func TestFailClosedManagedPolicyGroupWithRealDispatcherAndFreedomFirst(t *testing.T) {
	instance, err := core.New(&core.Config{})
	common.Must(err)
	t.Cleanup(func() { _ = instance.Close() })

	ohm, err := outbound.New(context.Background(), nil)
	common.Must(err)
	arrivals := make(chan string, 16)
	var freedomHits atomic.Int64
	// Register "freedom" FIRST so ohm.GetDefaultHandler() returns "freedom".
	common.Must(ohm.AddHandler(context.Background(), &recordingOutboundHandler{tag: "freedom", arrivals: arrivals, hits: &freedomHits}))
	for _, tag := range []string{"elarni-policy-block", "node-a", "node-b"} {
		common.Must(ohm.AddHandler(context.Background(), &recordingOutboundHandler{tag: tag, arrivals: arrivals}))
	}
	if def := ohm.GetDefaultHandler(); def == nil || def.Tag() != "freedom" {
		t.Fatalf("default handler = %v, want freedom", def)
	}

	r := new(Router)
	common.Must(r.Init(context.Background(), policySetConfig(t, "10.0.0.0/8", "freedom", "g-empty", "g-empty-slice", "g-missing"), &setDNS{answer: "10.0.0.1"}, ohm, nil))
	t.Cleanup(func() { _ = r.Close() })

	disp := new(dispatcher.DefaultDispatcher)
	common.Must(disp.Init(&dispatcher.Config{}, ohm, r, nil, nil))
	t.Cleanup(func() { _ = disp.Close() })

	// Finding 3: empty/nil Members rejects non-empty initial selection on install.
	for _, emptyMembers := range [][]string{nil, {}} {
		if _, err := r.InstallPolicyGroups(PolicyConfig{
			Revision: 9, BlockTag: "elarni-policy-block",
			Groups: []PolicyGroupConfig{{Balancer: "g-empty", Member: "freedom", Members: emptyMembers}},
		}); err == nil {
			t.Fatalf("InstallPolicyGroups accepted non-empty member with empty Members=%v", emptyMembers)
		}
	}

	common.Must2(r.InstallPolicyGroups(PolicyConfig{
		Revision: 10, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{
			{Balancer: "g1", Member: "node-a", Members: []string{"node-a", "node-b"}},
			{Balancer: "g2", Member: "", Members: []string{"node-a"}},
			{Balancer: "g-empty", Member: "", Members: nil},
			{Balancer: "g-empty-slice", Member: "", Members: []string{}},
			{Balancer: "g-missing", Member: "not-registered-in-ohm", Members: []string{"not-registered-in-ohm"}},
		},
	}))

	// Finding 3: empty repair-state groups (both nil and []string{}) reject SelectPolicyGroup and
	// UpdatePolicySelections targeting registered outbounds such as "freedom" or "node-a".
	for _, bal := range []string{"g-empty", "g-empty-slice"} {
		if _, err := r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: bal, Member: "freedom"}}); err == nil {
			t.Fatalf("SelectPolicyGroup(%s, freedom) succeeded on empty group", bal)
		}
		if _, err := r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: bal, Member: "node-a"}}); err == nil {
			t.Fatalf("UpdatePolicySelections(%s, node-a) succeeded on empty group", bal)
		}
	}
	// Missing member at install time already exposes EffectiveTag == blockTag (Finding 4).
	if gm, ok := r.PolicySelection("g-missing"); !ok || gm.EffectiveTag != "elarni-policy-block" {
		t.Fatalf("g-missing PolicySelection = %+v, want EffectiveTag=elarni-policy-block", gm)
	}
	if got, err := r.GetOverrideTarget("g-missing"); err != nil || got != "elarni-policy-block" {
		t.Fatalf("g-missing GetOverrideTarget = (%q, %v), want elarni-policy-block", got, err)
	}

	baseCtx := context.WithValue(context.Background(), core.XrayKey(1), instance)
	dispatchHost := func(host string) string {
		t.Helper()
		ctx := session.ContextWithInbound(baseCtx, &session.Inbound{Tag: "app"})
		reader, _ := pipe.New(pipe.WithoutSizeLimit())
		_, writer := pipe.New(pipe.WithoutSizeLimit())
		common.Must(disp.DispatchLink(ctx, net.TCPDestination(net.DomainAddress(host), 443), &transport.Link{Reader: reader, Writer: writer}))
		select {
		case got := <-arrivals:
			return got
		case <-time.After(5 * time.Second):
			t.Fatalf("DispatchLink(%s) timed out", host)
			return ""
		}
	}

	for host, want := range map[string]string{
		"g1.test":            "node-a",
		"g2.test":            "elarni-policy-block",
		"g-empty.test":       "elarni-policy-block",
		"g-empty-slice.test": "elarni-policy-block",
		"g-missing.test":     "elarni-policy-block",
	} {
		if got := dispatchHost(host); got != want {
			t.Fatalf("%s dispatched to %q, want %q", host, got, want)
		}
	}

	// Sniffing-paused policy-only flow in DefaultDispatcher keeps its pre-switch pin (node-a).
	ctx := session.ContextWithInbound(baseCtx, &session.Inbound{Tag: "app"})
	ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: session.SniffingRequest{
		Enabled: true, RouteOnly: true, OverrideDestinationForProtocol: []string{"http", "tls"},
	}})
	uplink, toUplink := pipe.New(pipe.WithoutSizeLimit())
	_, downlink := pipe.New(pipe.WithoutSizeLimit())
	reader := &blockingFirstRead{TimeoutReader: uplink, asked: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		done <- disp.DispatchLink(ctx, net.TCPDestination(net.DomainAddress("g1.test"), 80), &transport.Link{Reader: reader, Writer: downlink})
	}()
	<-reader.asked
	common.Must2(r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: "g1", Member: "node-b"}}))
	common.Must(toUplink.WriteMultiBuffer(buf.MergeBytes(nil, []byte("GET / HTTP/1.1\r\nHost: g1.test\r\n\r\n"))))
	close(reader.release)
	if got := <-arrivals; got != "node-a" {
		t.Fatalf("sniffing-paused policy flow went to %q, want node-a", got)
	}
	common.Must(<-done)
	if got := dispatchHost("g1.test"); got != "node-b" {
		t.Fatalf("post-switch g1.test went to %q, want node-b", got)
	}

	// Removing node-b from outbound.Manager, clearing g1, and invalidating g1 all fail closed.
	common.Must(ohm.RemoveHandler(context.Background(), "node-b"))
	if got := dispatchHost("g1.test"); got != "elarni-policy-block" {
		t.Fatalf("removed member went to %q, want elarni-policy-block", got)
	}
	common.Must2(r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: "g1", Member: ""}}))
	if got := dispatchHost("g1.test"); got != "elarni-policy-block" {
		t.Fatalf("cleared g1 went to %q, want elarni-policy-block", got)
	}
	common.Must2(r.InstallPolicyGroups(PolicyConfig{
		Revision: 11, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{{Balancer: "g2", Member: "node-a", Members: []string{"node-a"}}},
	}))
	if got := dispatchHost("g1.test"); got != "elarni-policy-block" {
		t.Fatalf("invalidated g1 went to %q, want elarni-policy-block", got)
	}
	if freedomHits.Load() != 0 {
		t.Fatalf("freedom received %d leaked policy flows, want 0", freedomHits.Load())
	}
	// Confirm the hazard itself: unmanaged empty balancer falls back to default freedom handler.
	if got := dispatchHost("unmanaged.test"); got != "freedom" || freedomHits.Load() != 1 {
		t.Fatalf("unmanaged balancer went to %q (freedom hits=%d), want freedom/1", got, freedomHits.Load())
	}
	// Re-installing g1 after invalidation strictly increases its groupGeneration (never resets to 1).
	common.Must2(r.InstallPolicyGroups(PolicyConfig{
		Revision: 12, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{
			{Balancer: "g1", Member: "node-a", Members: []string{"node-a"}},
			{Balancer: "g2", Member: "node-a", Members: []string{"node-a"}},
		},
	}))
	if gen, ok := r.GroupGeneration("g1"); !ok || gen <= 3 {
		t.Fatalf("re-installed g1 generation = %d (ok=%v), want > 3", gen, ok)
	}
}

func TestInterleavedGlobalSelectPolicySwitchesRuleSetsAndPinTo(t *testing.T) {
	r, own, other := newPolicyRouter(t, true)
	common.Must2(r.InstallPolicyGroups(PolicyConfig{
		Revision: 3, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{
			{Balancer: "g1", Member: "m1", Members: []string{"m1", "m2", "m3"}},
			{Balancer: "g2", Member: "k1", Members: []string{"k1", "k2"}},
		},
	}))
	common.Must2(r.Select("servers", "a1", ""))
	flow1 := r.Pin(context.Background())

	began, release, decided := pauseOneDecision(t, r, "g1.test")
	<-began
	seqB1 := common.Must2(r.Select("servers", "b1", "other"))
	common.Must2(r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: "g1", Member: "m2"}}))
	common.Must2(r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: "g2", Member: "k2"}}))
	common.Must2(r.Select("servers", "a2", ""))
	release()

	if got := (<-decided).GetOutboundTag(); got != "m1" {
		t.Fatalf("paused dispatch saw %q, want m1", got)
	}
	assertRoutes(t, r, routing.PinnedFromContext(flow1), map[string]string{"site.test": "a1", "g1.test": "m1", "g2.test": "k1"})
	if dns.FlowClient(flow1, nil) != dns.Client(own) {
		t.Fatal("flow1 lost own DNS client")
	}
	assertRoutes(t, r, routing.PinnedFromContext(r.Repin(flow1)), map[string]string{"site.test": "a2", "g1.test": "m2", "g2.test": "k2"})

	// PinTo carries standby DNS and current policy choices without advancing any counter or PathMoved.
	recB, polB, routeB := r.Moves(), r.PolicySequence(), r.RouteGeneration()
	ownB, otherB := own.moves(), other.moves()
	check, err := r.PinTo(context.Background(), "servers", "b1", "other")
	if err != nil {
		t.Fatal(err)
	}
	if dns.FlowClient(check, nil) != dns.Client(standbyDNS{other}) {
		t.Fatal("PinTo did not carry standby DNS")
	}
	if pin := routing.PolicyPinnedFromContext(check); pin == nil || pin.RuleSet() != "other" || pin.Move() != 0 {
		t.Fatalf("unexpected PinTo snapshot: %+v", pin)
	}
	assertRoutes(t, r, routing.PinnedFromContext(check), map[string]string{"site.test": "b1", "g1.test": "m2", "g2.test": "k2"})
	if r.Moves() != recB || r.PolicySequence() != polB || r.RouteGeneration() != routeB ||
		own.moves() != ownB || other.moves() != otherB {
		t.Fatal("PinTo altered counters or DNS PathMoved state")
	}

	// ContextWithRuleSet("other") + Repin stays on "other" with server "b1" while tracking policy updates.
	common.Must2(r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: "g1", Member: "m3"}}))
	otherOwn := r.Repin(routing.ContextWithRuleSet(context.Background(), "other"))
	if pin := routing.PolicyPinnedFromContext(otherOwn); pin == nil || pin.RuleSet() != "other" || pin.Move() != seqB1 || dns.FlowClient(otherOwn, nil) != dns.Client(other) {
		t.Fatalf("rule-set bound Repin got %+v, want other/move %d", pin, seqB1)
	}
	assertRoutes(t, r, routing.PinnedFromContext(otherOwn), map[string]string{"site.test": "b1", "g1.test": "m3", "g2.test": "k2"})
	// Moving back to b1 under "other" must not spuriously call PathMoved after policy refreshes.
	otherB = other.moves()
	common.Must2(r.Select("servers", "b1", "other"))
	if other.moves() != otherB {
		t.Fatalf("moving back to b1 under other spuriously called PathMoved (%d -> %d)", otherB, other.moves())
	}
}

func TestConcurrentGlobalSelectAndPolicySwitchesMergeWithoutTornState(t *testing.T) {
	// Concurrent global Select + SelectPolicyGroup preserve both updates.
	for range 32 {
		r, _, _ := newPolicyRouter(t, true)
		common.Must2(r.InstallPolicyGroups(PolicyConfig{
			Revision: 1, BlockTag: "elarni-policy-block",
			Groups: []PolicyGroupConfig{
				{Balancer: "g1", Member: "m1", Members: []string{"m1", "m2"}},
				{Balancer: "g2", Member: "k1", Members: []string{"k1", "k2"}},
			},
		}))
		common.Must2(r.Select("servers", "a1", ""))
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); <-start; common.Must2(r.Select("servers", "b1", "other")) }()
		go func() {
			defer wg.Done()
			<-start
			common.Must2(r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: "g1", Member: "m2"}}))
		}()
		close(start)
		wg.Wait()
		seq, set, bal, mem := r.Selected()
		g1, ok := r.PolicySelection("g1")
		if seq != 2 || set != "other" || bal != "servers" || mem != "b1" || !ok || g1.EffectiveTag != "m2" {
			t.Fatalf("concurrent update lost: global=(%d,%q,%q,%q) g1=%+v", seq, set, bal, mem, g1)
		}
	}

	r, _, _ := newPolicyRouter(t, true)
	common.Must2(r.InstallPolicyGroups(PolicyConfig{
		Revision: 1, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{
			{Balancer: "g1", Member: "m1", Members: []string{"m1", "m2", "m3", "m4"}},
			{Balancer: "g2", Member: "k1", Members: []string{"k1", "k2", "k3", "k4"}},
		},
	}))
	common.Must2(r.Select("servers", "a1", ""))

	const iterations = 150
	var wg sync.WaitGroup
	var failed atomic.Bool
	fail := func(format string, args ...any) { failed.Store(true); t.Errorf(format, args...) }

	wg.Add(4)
	go func() {
		defer wg.Done()
		moves := [][2]string{{"a1", ""}, {"b1", "other"}, {"a2", ""}, {"b2", "other"}}
		for i := range iterations {
			if _, err := r.Select("servers", moves[i%4][0], moves[i%4][1]); err != nil {
				fail("Select: %v", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		m := []string{"m1", "m2", "m3", "m4", ""}
		for i := range iterations {
			if _, err := r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: "g1", Member: m[i%len(m)]}}); err != nil {
				fail("g1: %v", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		m := []string{"k1", "k2", "", "k3", "k4"}
		for i := range iterations {
			if _, err := r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: "g2", Member: m[i%len(m)]}}); err != nil {
				fail("g2: %v", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := range iterations / 2 {
			u := []PolicySelectionUpdate{{Balancer: "g1", Member: "m1"}, {Balancer: "g2", Member: "k2"}}
			if i%2 == 1 {
				u[0].Member, u[1].Member = "m3", "k4"
			}
			if _, err := r.UpdatePolicySelections(u); err != nil {
				fail("batch: %v", err)
				return
			}
		}
	}()

	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range iterations {
				ctx := r.Pin(context.Background())
				if i%3 == 0 {
					ctx = r.Repin(ctx)
				}
				snap := routing.PolicyPinnedFromContext(ctx)
				if snap == nil {
					fail("nil pinned snapshot")
					return
				}
				pin := routing.PinnedFromContext(ctx)
				g1Want, ok1 := snap.PolicySelection("g1")
				g2Want, ok2 := snap.PolicySelection("g2")
				if !ok1 || !ok2 {
					fail("missing policy group in snapshot")
					return
				}
				if rt, err := r.PickRoute(domainContext("site.test", pin)); err != nil || rt.GetOutboundTag() != snap.RecoveryMember() {
					fail("torn global route: got (%v,%v) want %q", rt, err, snap.RecoveryMember())
					return
				}
				if rt, err := r.PickRoute(domainContext("g1.test", pin)); err != nil || rt.GetOutboundTag() != g1Want.EffectiveTag {
					fail("torn g1 route: got (%v,%v) want %q", rt, err, g1Want.EffectiveTag)
					return
				}
				if rt, err := r.MatchRoute(domainContext("g2.test", pin)); err != nil || rt.GetOutboundTag() != g2Want.EffectiveTag {
					fail("torn g2 route: got (%v,%v) want %q", rt, err, g2Want.EffectiveTag)
					return
				}
				if i%5 == 0 {
					check, err := r.PinTo(context.Background(), "servers", "b1", "other")
					if err != nil {
						fail("PinTo: %v", err)
						return
					}
					wantG1, _ := routing.PolicyPinnedFromContext(check).PolicySelection("g1")
					if cr, err := r.PickRoute(domainContext("g1.test", routing.PinnedFromContext(check))); err != nil || cr.GetOutboundTag() != wantG1.EffectiveTag {
						fail("torn PinTo g1: got (%v,%v) want %q", cr, err, wantG1.EffectiveTag)
						return
					}
				}
			}
		}()
	}

	wg.Wait()
	if failed.Load() {
		t.FailNow()
	}
	if r.Moves() != 1+iterations {
		t.Fatalf("Moves() = %d, want %d", r.Moves(), 1+iterations)
	}
}

func TestPolicyValidationGuardsBatchUpdatesAndAtomicReload(t *testing.T) {
	r, _, _ := newPolicyRouter(t, false)
	for i, bad := range []PolicyConfig{
		{Revision: 1},
		{Revision: 1, BlockTag: "block", Groups: []PolicyGroupConfig{{Balancer: ""}}},
		{Revision: 1, Groups: []PolicyGroupConfig{{Balancer: "g1"}}},
		{Revision: 1, BlockTag: "block", Groups: []PolicyGroupConfig{{Balancer: "g1"}, {Balancer: "g1"}}},
		{Revision: 1, BlockTag: "block", Groups: []PolicyGroupConfig{{Balancer: "missing"}}},
		{Revision: 1, BlockTag: "block", Groups: []PolicyGroupConfig{{Balancer: "g1", Members: []string{""}}}},
		{Revision: 1, BlockTag: "block", Groups: []PolicyGroupConfig{{Balancer: "g1", Members: []string{"m1", "m1"}}}},
		{Revision: 1, BlockTag: "block", Groups: []PolicyGroupConfig{{Balancer: "g1", Member: "m9", Members: []string{"m1"}}}},
	} {
		if _, err := r.InstallPolicyGroups(bad); err == nil {
			t.Fatalf("invalid config %d unexpectedly succeeded", i)
		}
	}
	if r.Snapshot() != nil || r.PolicySequence() != 0 || r.RouteGeneration() != 0 {
		t.Fatal("failed installs mutated router state")
	}

	common.Must2(r.InstallPolicyGroups(PolicyConfig{
		Revision: 1, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{
			{Balancer: "g2", Member: "k1", Members: []string{"k1", "k2"}},
			{Balancer: "g1", Member: "m1", Members: []string{"m1", "m2"}},
		},
	}))

	// F1 guards: global Select, SetOverrideTarget, and PinTo reject managed policy balancers.
	if _, err := r.Select("g1", "m2", ""); err == nil {
		t.Fatal("Select accepted managed policy balancer")
	}
	if err := r.SetOverrideTarget("g1", "m2"); err == nil {
		t.Fatal("SetOverrideTarget accepted managed policy balancer")
	}
	if _, err := r.PinTo(context.Background(), "g1", "m2", ""); err == nil {
		t.Fatal("PinTo accepted managed policy balancer")
	}
	if got, err := r.GetOverrideTarget("g1"); err != nil || got != "m1" {
		t.Fatalf("GetOverrideTarget(g1) = (%q, %v), want m1", got, err)
	}

	// Global SetOverrideTarget works in policy-only mode and preserves policy selections.
	common.Must(r.SetOverrideTarget("servers", "a1"))
	if seq, _, bal, mem := r.Selected(); seq != 1 || bal != "servers" || mem != "a1" {
		t.Fatalf("SetOverrideTarget global move failed: (%d, %q, %q)", seq, bal, mem)
	}
	if _, err := r.InstallPolicyGroups(PolicyConfig{
		Revision: 2, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{{Balancer: "servers", Member: "a1", Members: []string{"a1"}}},
	}); err == nil {
		t.Fatal("InstallPolicyGroups accepted global Recovery balancer collision")
	}

	// Atomic batch with ExpectedGeneration: stale generation rejects whole batch; matching commits both.
	if _, err := r.UpdatePolicySelections([]PolicySelectionUpdate{
		{Balancer: "g1", Member: "m2", ExpectedGeneration: 1},
		{Balancer: "g2", Member: "k2", ExpectedGeneration: 99},
	}); err == nil {
		t.Fatal("stale ExpectedGeneration succeeded")
	}
	if g1, _ := r.PolicySelection("g1"); g1.Member != "m1" || g1.Generation != 1 {
		t.Fatalf("failed batch partially updated g1: %+v", g1)
	}
	if _, err := r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: "g1", Member: "unlisted"}}); err == nil {
		t.Fatal("SelectPolicyGroup accepted unlisted member")
	}
	polB, routeB := r.PolicySequence(), r.RouteGeneration()
	batch := common.Must2(r.UpdatePolicySelections([]PolicySelectionUpdate{
		{Balancer: "g1", Member: "m2", ExpectedGeneration: 1},
		{Balancer: "g2", Member: "k2", ExpectedGeneration: 1},
	}))
	if batch.PolicySequence() != polB+1 || batch.RouteGeneration() != routeB+1 || batch.RecoverySequence() != 1 {
		t.Fatalf("batch counters wrong: pol=%d route=%d rec=%d", batch.PolicySequence(), batch.RouteGeneration(), batch.RecoverySequence())
	}

	// ReloadRules preserves policies and rejects dropping an active policy balancer.
	polB, routeB = r.PolicySequence(), r.RouteGeneration()
	if err := r.ReloadRules(setRules(t, "10.0.0.0/8", "own-direct"), false); err == nil {
		t.Fatal("ReloadRules dropped active policy balancers")
	}
	common.Must(r.ReloadRules(policySetConfig(t, "10.0.0.0/8", "own-2"), false))
	if r.RouteGeneration() != routeB+1 || r.PolicySequence() != polB || r.Moves() != 1 {
		t.Fatalf("ReloadRules counters wrong: route=%d pol=%d rec=%d", r.RouteGeneration(), r.PolicySequence(), r.Moves())
	}

	// Atomic ReloadRuleSetsWithPolicy keeps unchanged g1 gen, bumps changed g2, adds g3, rolls back on error.
	common.Must(r.ReloadPublishingWithPolicy(policySetConfig(t, "10.0.0.0/8", "own-3", "g3"), nil, &PolicyConfig{
		Revision: 2, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{
			{Balancer: "g1", Member: "m2", Members: []string{"m1", "m2"}},
			{Balancer: "g2", Member: "k1", Members: []string{"k1", "k2"}},
			{Balancer: "g3", Member: ""},
		},
	}, nil))
	g1, _ := r.PolicySelection("g1")
	g2, _ := r.PolicySelection("g2")
	g3, _ := r.PolicySelection("g3")
	if r.Snapshot().ManifestRevision() != 2 || g1.Generation != 2 || g2.Generation != 3 || g3.Generation != 1 || g3.EffectiveTag != "elarni-policy-block" {
		t.Fatalf("atomic reload state wrong: rev=%d g1=%+v g2=%+v g3=%+v", r.Snapshot().ManifestRevision(), g1, g2, g3)
	}
	routeB = r.RouteGeneration()
	if err := r.ReloadPublishingWithPolicy(policySetConfig(t, "10.0.0.0/8", "bad"), nil, &PolicyConfig{
		Revision: 3, BlockTag: "elarni-policy-block", Groups: []PolicyGroupConfig{{Balancer: "nope"}},
	}, nil); err == nil || r.Snapshot().ManifestRevision() != 2 || r.RouteGeneration() != routeB {
		t.Fatalf("failed ReloadRuleSetsWithPolicy did not roll back cleanly: err=%v rev=%d", err, r.Snapshot().ManifestRevision())
	}
	common.Must(r.RemoveRule("rest"))
	if r.RouteGeneration() != routeB+1 || r.Moves() != 1 {
		t.Fatalf("RemoveRule counters wrong: route=%d rec=%d", r.RouteGeneration(), r.Moves())
	}

	// Multi-set policy-only ReloadRuleSets + ReloadRuleSetsWithPolicy with backup-set-only policy balancer.
	multi, _, _ := newPolicyRouter(t, true)
	common.Must2(multi.InstallPolicyGroups(PolicyConfig{
		Revision: 1, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{
			{Balancer: "g1", Member: "m1", Members: []string{"m1", "m2"}},
			{Balancer: "g2", Member: "k1", Members: []string{"k1", "k2"}},
		},
	}))
	common.Must(multi.ReloadPublishingWithPolicy(policySetConfig(t, "10.0.0.0/8", "own-2"), map[string]*Config{"other": policySetConfig(t, "192.0.2.0/24", "other-2")}, nil, nil))
	if multi.Moves() != 0 {
		t.Fatalf("policy-only multi-set reload advanced Moves to %d", multi.Moves())
	}
	common.Must2(multi.Select("servers", "b1", "other"))
	common.Must(multi.ReloadPublishingWithPolicy(
		policySetConfig(t, "10.0.0.0/8", "own-3"),
		map[string]*Config{"other": policySetConfig(t, "192.0.2.0/24", "other-3", "g3")},
		&PolicyConfig{
			Revision: 5, BlockTag: "elarni-policy-block",
			Groups: []PolicyGroupConfig{
				{Balancer: "g1", Member: "m1", Members: []string{"m1", "m2"}},
				{Balancer: "g2", Member: "k2", Members: []string{"k1", "k2"}},
				{Balancer: "g3", Member: "z1", Members: []string{"z1"}},
			},
		}, nil,
	))
	if seq, set, _, mem := multi.Selected(); seq != 1 || set != "other" || mem != "b1" {
		t.Fatalf("multi-set ReloadRuleSetsWithPolicy altered global selection: (%d,%q,%q)", seq, set, mem)
	}
	assertRoutes(t, multi, nil, map[string]string{"g3.test": "z1"})
}

func TestLegacyNonPolicyRouterKeepsF5CountersAligned(t *testing.T) {
	sets := newTwoSets(t)
	snap := sets.router.Snapshot()
	if snap == nil || snap.HasPolicies() || snap.RecoverySequence() != 1 || snap.PolicySequence() != 0 || snap.RouteGeneration() != 1 {
		t.Fatalf("unexpected legacy snapshot: %+v", snap)
	}
	common.Must(sets.router.ReloadPublishingWithPolicy(setRules(t, "10.0.0.0/8", "own-2"), map[string]*Config{"other": setRules(t, "192.0.2.0/24", "other-2")}, nil, nil))
	if sets.router.Moves() != 1 || sets.router.PolicySequence() != 0 || sets.router.RouteGeneration() != 2 {
		t.Fatalf("unexpected counters after reload: moves=%d pol=%d route=%d", sets.router.Moves(), sets.router.PolicySequence(), sets.router.RouteGeneration())
	}
	common.Must2(sets.router.Select("servers", "b1", "other"))
	if sets.router.Moves() != 2 || sets.router.PolicySequence() != 0 || sets.router.RouteGeneration() != 3 {
		t.Fatalf("unexpected counters after second Select: moves=%d pol=%d route=%d", sets.router.Moves(), sets.router.PolicySequence(), sets.router.RouteGeneration())
	}
}

// Finding 1 regression: a paused PickRoute (and an already-pinned flow) must evaluate the
// snapshot's immutable rules alongside its selections so a concurrent reload cannot combine rev 2
// rules (site.test -> g2) with rev 1 selections (g2 -> B). MatchRoute preserves open_connections.go
// recheck semantics by evaluating the rule set's current rules.
func TestReloadDoesNotMixOldSelectionsWithNewRulesOnPausedDispatch(t *testing.T) {
	ohm, err := outbound.New(context.Background(), nil)
	common.Must(err)
	for _, tag := range []string{"elarni-policy-block", "A", "B", "C", "direct-1", "direct-2"} {
		common.Must(ohm.AddHandler(context.Background(), &recordingOutboundHandler{tag: tag}))
	}
	makeCfg := func(siteTarget, fallback string) *Config {
		siteDom, err := geodata.ParseDomainRules([]string{"site.test"}, geodata.Domain_Full)
		common.Must(err)
		return &Config{
			DomainStrategy: Config_AsIs,
			BalancingRule: []*BalancingRule{
				{Tag: "g1", OutboundSelector: []string{"elarni-exact:elarni-policy-block"}},
				{Tag: "g2", OutboundSelector: []string{"elarni-exact:elarni-policy-block"}},
			},
			Rule: []*RoutingRule{
				{RuleTag: "site", Domain: siteDom, TargetTag: &RoutingRule_BalancingTag{BalancingTag: siteTarget}},
				{RuleTag: "rest", Networks: []net.Network{net.Network_TCP}, TargetTag: &RoutingRule_Tag{Tag: fallback}},
			},
		}
	}
	r := new(Router)
	common.Must(r.Init(context.Background(), makeCfg("g1", "direct-1"), &setDNS{answer: "10.0.0.1"}, ohm, nil))
	t.Cleanup(func() { _ = r.Close() })

	common.Must2(r.InstallPolicyGroups(PolicyConfig{
		Revision: 1, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{
			{Balancer: "g1", Member: "A", Members: []string{"A"}},
			{Balancer: "g2", Member: "B", Members: []string{"B", "C"}},
		},
	}))
	rev1Flow := r.Pin(context.Background())

	// Pause PickRoute under rev 1; reload to rev 2 where site.test -> g2 and g2 moves B -> C.
	began, release, decided := pauseOneDecision(t, r, "site.test")
	<-began
	common.Must(r.ReloadPublishingWithPolicy(makeCfg("g2", "direct-2"), nil, &PolicyConfig{
		Revision: 2, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{
			{Balancer: "g1", Member: "A", Members: []string{"A"}},
			{Balancer: "g2", Member: "C", Members: []string{"B", "C"}},
		},
	}, nil))
	release()

	paused := (<-decided).(routing.PolicyRoute)
	if paused.GetOutboundTag() != "A" || paused.PolicyGroup() != "g1" || paused.RouteGeneration() != 1 {
		t.Fatalf("paused rev 1 PickRoute mixed rules/selections: tag=%q group=%q routeGen=%d, want A/g1/1",
			paused.GetOutboundTag(), paused.PolicyGroup(), paused.RouteGeneration())
	}
	// Earlier Pin(ctx) keeps rev 1 rules + rev 1 selections (-> A).
	assertRoutes(t, r, routing.PinnedFromContext(rev1Flow), map[string]string{"site.test": "A", "other.test": "direct-1"})
	// New flow uses rev 2 rules + rev 2 selections (-> C).
	assertRoutes(t, r, nil, map[string]string{"site.test": "C", "other.test": "direct-2"})

	// Same atomicity under plain ReloadRules (no policy change): paused PickRoute keeps rev 2's
	// direct-2 fallback while ReloadRules swaps fallback to direct-1.
	began2, release2, decided2 := pauseOneDecision(t, r, "other.test")
	<-began2
	common.Must(r.ReloadRules(makeCfg("g2", "direct-1"), false))
	release2()
	if got := (<-decided2).GetOutboundTag(); got != "direct-2" {
		t.Fatalf("paused PickRoute across ReloadRules saw %q, want pre-reload direct-2", got)
	}

	// MatchRoute intentionally evaluates the rule set's CURRENT rules (open_connections.go:155-161).
	matchRev1, err := r.MatchRoute(domainContext("site.test", routing.PinnedFromContext(rev1Flow)))
	if err != nil || matchRev1.GetOutboundTag() != "B" {
		t.Fatalf("MatchRoute with rev 1 pin against current rev 2 rules = (%v, %v), want g2/B", matchRev1, err)
	}
}

// Finding 2 regression: installing policy groups before any global Recovery Select leaves
// chosen.member empty; a subsequent first Select or SetOverrideTarget must NOT mutate an
// already-pinned or paused policy-only flow via Balancer.override.
func TestFirstRecoverySelectDoesNotMutatePinnedPolicyOnlyFlow(t *testing.T) {
	for _, viaOverride := range []bool{false, true} {
		name := "Select"
		if viaOverride {
			name = "SetOverrideTarget"
		}
		t.Run(name, func(t *testing.T) {
			ohm, err := outbound.New(context.Background(), nil)
			common.Must(err)
			for _, tag := range []string{"elarni-policy-block", "A", "B", "m1"} {
				common.Must(ohm.AddHandler(context.Background(), &recordingOutboundHandler{tag: tag}))
			}
			siteDom, err := geodata.ParseDomainRules([]string{"site.test"}, geodata.Domain_Full)
			common.Must(err)
			g1Dom, err := geodata.ParseDomainRules([]string{"g1.test"}, geodata.Domain_Full)
			common.Must(err)
			cfg := &Config{
				DomainStrategy: Config_AsIs,
				BalancingRule: []*BalancingRule{
					{Tag: "servers", OutboundSelector: []string{"elarni-exact:A"}},
					{Tag: "g1", OutboundSelector: []string{"elarni-exact:elarni-policy-block"}},
				},
				Rule: []*RoutingRule{
					{RuleTag: "g1", Domain: g1Dom, TargetTag: &RoutingRule_BalancingTag{BalancingTag: "g1"}},
					{RuleTag: "default", Domain: siteDom, TargetTag: &RoutingRule_BalancingTag{BalancingTag: "servers"}},
				},
			}
			r := new(Router)
			common.Must(r.Init(context.Background(), cfg, &setDNS{answer: "10.0.0.1"}, ohm, nil))
			t.Cleanup(func() { _ = r.Close() })

			common.Must2(r.InstallPolicyGroups(PolicyConfig{
				Revision: 1, BlockTag: "elarni-policy-block",
				Groups: []PolicyGroupConfig{{Balancer: "g1", Member: "m1", Members: []string{"m1"}}},
			}))
			pinnedBefore := r.Pin(context.Background())

			began, release, decided := pauseOneDecision(t, r, "site.test")
			<-began
			if viaOverride {
				common.Must(r.SetOverrideTarget("servers", "B"))
			} else {
				common.Must2(r.Select("servers", "B", ""))
			}
			release()

			paused := (<-decided).(routing.PolicyRoute)
			if paused.GetOutboundTag() != "A" || paused.RouteGeneration() != 1 {
				t.Fatalf("paused policy-only flow mutated by first %s: tag=%q routeGen=%d, want A/1",
					name, paused.GetOutboundTag(), paused.RouteGeneration())
			}
			assertRoutes(t, r, routing.PinnedFromContext(pinnedBefore), map[string]string{"site.test": "A", "g1.test": "m1"})
			assertRoutes(t, r, nil, map[string]string{"site.test": "B", "g1.test": "m1"})
		})
	}
}

// Finding 4 + Round 2 Finding 3 regression: missing handlers when r.ohm != nil always fail closed
// (even on an empty outbound.Manager); AddHandler, RemoveHandler, and Close on outbound.Manager
// automatically notify Router to reconcile policy availability and publish F5 generations without
// any manual ReconcilePolicyAvailability() call; Router.Close unregisters its listener; concurrent
// handler mutations and policy switches/picks never deadlock or race.
func TestPolicyAvailabilityTransitionsAdvanceF5CountersAndStayCoherent(t *testing.T) {
	// Strict empty-ohm check: with r.ohm != nil and zero handlers registered, a selected member is
	// missing and must fail closed to blockTag; adding the handler automatically restores it.
	emptyOhm, err := outbound.New(context.Background(), nil)
	common.Must(err)
	emptyRouter := new(Router)
	common.Must(emptyRouter.Init(context.Background(), policySetConfig(t, "10.0.0.0/8", "direct"), &setDNS{answer: "10.0.0.1"}, emptyOhm, nil))
	t.Cleanup(func() { _ = emptyRouter.Close() })
	common.Must2(emptyRouter.InstallPolicyGroups(PolicyConfig{
		Revision: 1, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{{Balancer: "g1", Member: "node-a", Members: []string{"node-a"}}},
	}))
	if sel, _ := emptyRouter.PolicySelection("g1"); sel.EffectiveTag != "elarni-policy-block" || sel.Generation != 1 {
		t.Fatalf("empty-ohm PolicySelection = %+v, want EffectiveTag=elarni-policy-block gen=1", sel)
	}
	assertRoutes(t, emptyRouter, nil, map[string]string{"g1.test": "elarni-policy-block"})
	common.Must(emptyOhm.AddHandler(context.Background(), &recordingOutboundHandler{tag: "node-a"}))
	if sel, _ := emptyRouter.PolicySelection("g1"); sel.EffectiveTag != "node-a" || sel.Generation != 2 ||
		emptyRouter.PolicySequence() != 2 || emptyRouter.RouteGeneration() != 2 || emptyRouter.Moves() != 0 {
		t.Fatalf("empty-ohm auto-restore after AddHandler = %+v pol=%d route=%d rec=%d",
			sel, emptyRouter.PolicySequence(), emptyRouter.RouteGeneration(), emptyRouter.Moves())
	}
	assertRoutes(t, emptyRouter, nil, map[string]string{"g1.test": "node-a"})

	// Availability loss + re-addition + Close lifecycle on a populated outbound.Manager, verified
	// immediately after each outbound.Manager call WITHOUT any manual ReconcilePolicyAvailability().
	ohm, err := outbound.New(context.Background(), nil)
	common.Must(err)
	for _, tag := range []string{"freedom", "elarni-policy-block", "node-a", "node-b", "k1"} {
		common.Must(ohm.AddHandler(context.Background(), &recordingOutboundHandler{tag: tag}))
	}
	own := &setDNS{answer: "10.0.0.1"}
	r := new(Router)
	common.Must(r.Init(context.Background(), policySetConfig(t, "10.0.0.0/8", "freedom"), own, ohm, nil))
	t.Cleanup(func() { _ = r.Close() })

	common.Must2(r.InstallPolicyGroups(PolicyConfig{
		Revision: 1, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{
			{Balancer: "g1", Member: "node-b", Members: []string{"node-a", "node-b"}},
			{Balancer: "g2", Member: "k1", Members: []string{"k1"}},
		},
	}))
	assertRoutes(t, r, nil, map[string]string{"g1.test": "node-b", "g2.test": "k1"})

	// Remove node-b: automatic notification immediately publishes g1 unavailable (gen 1->2),
	// policySequence (1->2), routeGeneration (1->2), leaving g2, recoverySequence, and DNS untouched.
	common.Must(ohm.RemoveHandler(context.Background(), "node-b"))
	g1Loss, _ := r.PolicySelection("g1")
	g2Loss, _ := r.PolicySelection("g2")
	if g1Loss.Member != "node-b" || g1Loss.EffectiveTag != "elarni-policy-block" || g1Loss.Generation != 2 ||
		g2Loss.EffectiveTag != "k1" || g2Loss.Generation != 1 || r.PolicySequence() != 2 || r.RouteGeneration() != 2 ||
		r.Moves() != 0 || own.moves() != 0 {
		t.Fatalf("unexpected state immediately after RemoveHandler: g1=%+v g2=%+v pol=%d route=%d rec=%d dns=%d",
			g1Loss, g2Loss, r.PolicySequence(), r.RouteGeneration(), r.Moves(), own.moves())
	}
	if got, err := r.GetOverrideTarget("g1"); err != nil || got != "elarni-policy-block" {
		t.Fatalf("GetOverrideTarget(g1) after RemoveHandler = (%q, %v), want elarni-policy-block", got, err)
	}
	routeLoss := common.Must2(r.PickRoute(domainContext("g1.test", nil)))
	if pr := routeLoss.(routing.PolicyRoute); routeLoss.GetOutboundTag() != "elarni-policy-block" ||
		pr.GroupGeneration() != 2 || pr.RouteGeneration() != 2 {
		t.Fatalf("PickRoute(g1.test) after RemoveHandler = tag=%q groupGen=%d routeGen=%d",
			routeLoss.GetOutboundTag(), pr.GroupGeneration(), pr.RouteGeneration())
	}
	assertRoutes(t, r, nil, map[string]string{"g2.test": "k1"})
	// Manual ReconcilePolicyAvailability after automatic reconciliation is an idempotent no-op.
	if same := common.Must2(r.ReconcilePolicyAvailability()); same.RouteGeneration() != 2 || same.PolicySequence() != 2 {
		t.Fatalf("idempotent ReconcilePolicyAvailability advanced counters: pol=%d route=%d", same.PolicySequence(), same.RouteGeneration())
	}

	// Re-add node-b: automatic notification immediately restores node-b and advances g1 generation
	// (2->3), policySequence (2->3), and routeGeneration (2->3) without manual reconcile.
	common.Must(ohm.AddHandler(context.Background(), &recordingOutboundHandler{tag: "node-b"}))
	g1Restored, _ := r.PolicySelection("g1")
	g2Restored, _ := r.PolicySelection("g2")
	if g1Restored.Member != "node-b" || g1Restored.EffectiveTag != "node-b" || g1Restored.Generation != 3 ||
		g2Restored.Generation != 1 || r.PolicySequence() != 3 || r.RouteGeneration() != 3 ||
		r.Moves() != 0 || own.moves() != 0 {
		t.Fatalf("unexpected state immediately after AddHandler: g1=%+v g2=%+v pol=%d route=%d rec=%d dns=%d",
			g1Restored, g2Restored, r.PolicySequence(), r.RouteGeneration(), r.Moves(), own.moves())
	}
	if got, err := r.GetOverrideTarget("g1"); err != nil || got != "node-b" {
		t.Fatalf("GetOverrideTarget(g1) after AddHandler = (%q, %v), want node-b", got, err)
	}
	routeRestored := common.Must2(r.PickRoute(domainContext("g1.test", nil)))
	if pr := routeRestored.(routing.PolicyRoute); routeRestored.GetOutboundTag() != "node-b" ||
		pr.GroupGeneration() != 3 || pr.RouteGeneration() != 3 {
		t.Fatalf("PickRoute(g1.test) after AddHandler = tag=%q groupGen=%d routeGen=%d",
			routeRestored.GetOutboundTag(), pr.GroupGeneration(), pr.RouteGeneration())
	}

	// Concurrent handler add/remove + policy switches + PickRoute under -race must never deadlock.
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for range 40 {
			_ = ohm.RemoveHandler(context.Background(), "node-b")
			_ = ohm.AddHandler(context.Background(), &recordingOutboundHandler{tag: "node-b"})
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 40 {
			member := "node-a"
			if i%2 == 0 {
				member = "node-b"
			}
			_, _ = r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: "g1", Member: member}})
		}
	}()
	go func() {
		defer wg.Done()
		for range 80 {
			_, _ = r.PickRoute(domainContext("g1.test", nil))
			_, _ = r.GetOverrideTarget("g1")
			_, _ = r.PolicySelection("g1")
		}
	}()
	wg.Wait()
	// Stabilize g1 on node-b and verify ohm.Close() automatically marks both groups unavailable.
	common.Must2(r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: "g1", Member: "node-b"}}))
	polBeforeClose := r.PolicySequence()
	routeBeforeClose := r.RouteGeneration()
	g1BeforeClose, _ := r.GroupGeneration("g1")
	g2BeforeClose, _ := r.GroupGeneration("g2")
	common.Must(ohm.Close())
	g1Closed, _ := r.PolicySelection("g1")
	g2Closed, _ := r.PolicySelection("g2")
	if g1Closed.EffectiveTag != "elarni-policy-block" || g1Closed.Generation != g1BeforeClose+1 ||
		g2Closed.EffectiveTag != "elarni-policy-block" || g2Closed.Generation != g2BeforeClose+1 ||
		r.PolicySequence() != polBeforeClose+1 || r.RouteGeneration() != routeBeforeClose+1 ||
		r.Moves() != 0 || own.moves() != 0 {
		t.Fatalf("unexpected state after ohm.Close(): g1=%+v g2=%+v pol=%d/%d route=%d/%d rec=%d dns=%d",
			g1Closed, g2Closed, r.PolicySequence(), polBeforeClose, r.RouteGeneration(), routeBeforeClose, r.Moves(), own.moves())
	}

	// Router.Close unregisters its handler listener from outbound.Manager.
	ohm2, err := outbound.New(context.Background(), nil)
	common.Must(err)
	for _, tag := range []string{"elarni-policy-block", "node-b"} {
		common.Must(ohm2.AddHandler(context.Background(), &recordingOutboundHandler{tag: tag}))
	}
	r2 := new(Router)
	common.Must(r2.Init(context.Background(), policySetConfig(t, "10.0.0.0/8", "elarni-policy-block"), &setDNS{answer: "10.0.0.1"}, ohm2, nil))
	common.Must2(r2.InstallPolicyGroups(PolicyConfig{
		Revision: 1, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{{Balancer: "g1", Member: "node-b", Members: []string{"node-b"}}},
	}))
	polAtClose, routeAtClose := r2.PolicySequence(), r2.RouteGeneration()
	common.Must(r2.Close())
	common.Must(ohm2.RemoveHandler(context.Background(), "node-b"))
	if r2.PolicySequence() != polAtClose || r2.RouteGeneration() != routeAtClose {
		t.Fatalf("closed router listener still fired: pol=%d->%d route=%d->%d",
			polAtClose, r2.PolicySequence(), routeAtClose, r2.RouteGeneration())
	}
}

// Finding 5 regression: current, routeGen, and per-rule-set latest/pinned snapshots publish in one
// atomic routerState store, so RouteGeneration, Pin, and rule-set-bound Repin always observe one
// consistent point-in-time state while preserving each rule set's last Recovery (balancer, member).
func TestSingleAtomicPublicationKeepsRouteGenAndRuleSetRepinCoherent(t *testing.T) {
	r, _, _ := newPolicyRouter(t, true)
	common.Must2(r.InstallPolicyGroups(PolicyConfig{
		Revision: 1, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{
			{Balancer: "g1", Member: "m1", Members: []string{"m1", "m2", "m3", "m4"}},
			{Balancer: "g2", Member: "k1", Members: []string{"k1", "k2"}},
		},
	}))
	seqOwn := common.Must2(r.Select("servers", "a1", ""))
	seqOther := common.Must2(r.Select("servers", "b1", "other"))

	assertCoherentState := func(label string) {
		t.Helper()
		st := r.state.Load()
		if st == nil || st.current == nil || st.ownLatest == nil || st.sets["other"].latest == nil {
			t.Fatalf("%s: incomplete routerState", label)
		}
		cur, ownPin, otherPin := st.current, st.ownLatest, st.sets["other"].latest
		if st.routeGen != cur.routeGen || st.routeGen != ownPin.routeGen || st.routeGen != otherPin.routeGen {
			t.Fatalf("%s: routeGen drift st=%d cur=%d own=%d other=%d", label, st.routeGen, cur.routeGen, ownPin.routeGen, otherPin.routeGen)
		}
		curG1, _ := cur.PolicySelection("g1")
		ownG1, _ := ownPin.PolicySelection("g1")
		otherG1, _ := otherPin.PolicySelection("g1")
		if curG1 != ownG1 || curG1 != otherG1 || cur.policySeq != ownPin.policySeq || cur.policySeq != otherPin.policySeq {
			t.Fatalf("%s: policy drift cur=%+v own=%+v other=%+v", label, curG1, ownG1, otherG1)
		}
		if ownPin.RecoveryMember() != "a1" || ownPin.RecoverySequence() != seqOwn || otherPin.RecoveryMember() != "b1" || otherPin.RecoverySequence() != seqOther {
			t.Fatalf("%s: rule-set Recovery state lost own=(%d,%q) other=(%d,%q)",
				label, ownPin.RecoverySequence(), ownPin.RecoveryMember(), otherPin.RecoverySequence(), otherPin.RecoveryMember())
		}
	}

	assertCoherentState("initial")
	common.Must2(r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: "g1", Member: "m2"}}))
	assertCoherentState("after SelectPolicyGroup")
	common.Must2(r.AdvancePolicySequence())
	assertCoherentState("after AdvancePolicySequence")
	common.Must(r.ReloadPublishingWithPolicy(policySetConfig(t, "10.0.0.0/8", "own-2"), map[string]*Config{"other": policySetConfig(t, "192.0.2.0/24", "other-2")}, nil, nil))
	assertCoherentState("after ReloadRuleSets")

	// Concurrent interleaving of policy switches with simultaneous readers checking RouteGeneration,
	// ordinary Pin, and rule-set-bound Repin monotonicity and single-state consistency under -race.
	const switches = 200
	var wg sync.WaitGroup
	var failed atomic.Bool
	fail := func(format string, args ...any) { failed.Store(true); t.Errorf(format, args...) }

	wg.Add(1)
	go func() {
		defer wg.Done()
		members := []string{"m1", "m2", "m3", "m4"}
		for i := range switches {
			if _, err := r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: "g1", Member: members[i%len(members)]}}); err != nil {
				fail("SelectPolicyGroup: %v", err)
				return
			}
		}
	}()

	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ownCtx := routing.ContextWithRuleSet(context.Background(), "")
			otherCtx := routing.ContextWithRuleSet(context.Background(), "other")
			for range switches {
				genBefore := r.RouteGeneration()
				curPin := routing.PolicyPinnedFromContext(r.Pin(context.Background()))
				ownPin := routing.PolicyPinnedFromContext(r.Repin(ownCtx))
				otherPin := routing.PolicyPinnedFromContext(r.Repin(otherCtx))
				genAfter := r.RouteGeneration()
				if curPin == nil || ownPin == nil || otherPin == nil {
					fail("nil pinned snapshot")
					return
				}
				// Monotonic ordering across atomic state publications: a later load can never go backward.
				if genBefore > curPin.RouteGeneration() || curPin.RouteGeneration() > ownPin.RouteGeneration() ||
					ownPin.RouteGeneration() > otherPin.RouteGeneration() || otherPin.RouteGeneration() > genAfter {
					fail("non-monotonic routeGen across atomic reads: before=%d cur=%d own=%d other=%d after=%d",
						genBefore, curPin.RouteGeneration(), ownPin.RouteGeneration(), otherPin.RouteGeneration(), genAfter)
					return
				}
				// Whenever two reader paths land on the same routeGen, they must agree on G1 completely.
				if curPin.RouteGeneration() == ownPin.RouteGeneration() {
					gCur, _ := curPin.PolicySelection("g1")
					gOwn, _ := ownPin.PolicySelection("g1")
					if gCur != gOwn {
						fail("same routeGen %d disagreed on g1: cur=%+v own=%+v", curPin.RouteGeneration(), gCur, gOwn)
						return
					}
				}
				if ownPin.RecoveryMember() != "a1" || otherPin.RecoveryMember() != "b1" {
					fail("rule-set Recovery lost: own=%q other=%q", ownPin.RecoveryMember(), otherPin.RecoveryMember())
					return
				}
			}
		}()
	}

	wg.Wait()
	if failed.Load() {
		t.FailNow()
	}
	assertCoherentState("final")
}

// Round 2 Finding 1 regression: a valid config with balancers and zero routing rules captures an
// authoritative empty rule slice in pinned snapshots; reloading to populate rules and update
// policy selections must NOT cause a paused or pinned PickRoute to fall back to the new rules.
func TestPinnedEmptyRuleSetDoesNotFallBackToPostReloadRules(t *testing.T) {
	ohm, err := outbound.New(context.Background(), nil)
	common.Must(err)
	for _, tag := range []string{"elarni-policy-block", "m1", "m2"} {
		common.Must(ohm.AddHandler(context.Background(), &recordingOutboundHandler{tag: tag}))
	}
	emptyConfig := &Config{
		DomainStrategy: Config_AsIs,
		BalancingRule: []*BalancingRule{
			{Tag: "servers", OutboundSelector: []string{"none"}},
			{Tag: "g1", OutboundSelector: []string{"none"}},
		},
		Rule: nil,
	}
	r := new(Router)
	common.Must(r.Init(context.Background(), emptyConfig, &setDNS{answer: "10.0.0.1"}, ohm, nil))
	t.Cleanup(func() { _ = r.Close() })

	// Policy-only pin on the empty rule set: g1 -> m1, zero rules.
	common.Must2(r.InstallPolicyGroups(PolicyConfig{
		Revision: 1, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{{Balancer: "g1", Member: "m1", Members: []string{"m1", "m2"}}},
	}))
	pinnedEmpty := routing.PinnedFromContext(r.Pin(context.Background()))
	if pinnedEmpty == nil {
		t.Fatal("policy-only pin on empty rule set returned nil")
	}

	// Pause a PickRoute that has pinned the empty rule set right before rule evaluation.
	began, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	decisionPinned = func() { once.Do(func() { close(began); <-release }) }
	t.Cleanup(func() { decisionPinned = nil })

	type routeResult struct {
		route routing.Route
		err   error
	}
	pausedDone := make(chan routeResult, 1)
	go func() {
		route, err := r.PickRoute(domainContext("g1.test", pinnedEmpty))
		pausedDone <- routeResult{route: route, err: err}
	}()
	<-began

	// Reload while paused: populate a rule g1.test -> g1 and switch g1 from m1 to m2.
	dom, err := geodata.ParseDomainRules([]string{"g1.test"}, geodata.Domain_Full)
	common.Must(err)
	populatedConfig := &Config{
		DomainStrategy: Config_AsIs,
		BalancingRule: []*BalancingRule{
			{Tag: "servers", OutboundSelector: []string{"none"}},
			{Tag: "g1", OutboundSelector: []string{"none"}},
		},
		Rule: []*RoutingRule{{
			RuleTag:   "rule-g1",
			Domain:    dom,
			TargetTag: &RoutingRule_BalancingTag{BalancingTag: "g1"},
		}},
	}
	common.Must(r.ReloadPublishingWithPolicy(populatedConfig, nil, &PolicyConfig{
		Revision: 2, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{{Balancer: "g1", Member: "m2", Members: []string{"m1", "m2"}}},
	}, nil))

	// Release paused PickRoute: must evaluate the pinned empty rule set (ErrNoClue), never mixing
	// the new g1.test -> g1 rule with the old m1 selection.
	close(release)
	res := <-pausedDone
	if res.err != common.ErrNoClue || res.route != nil {
		t.Fatalf("paused PickRoute on pinned empty rule set = (%v, %v), want (nil, ErrNoClue)", res.route, res.err)
	}
	// A subsequent PickRoute with the same empty pin also stays frozen to the empty rule set.
	if route, err := r.PickRoute(domainContext("g1.test", pinnedEmpty)); err != common.ErrNoClue || route != nil {
		t.Fatalf("PickRoute with old empty pin = (%v, %v), want (nil, ErrNoClue)", route, err)
	}
	// MatchRoute intentionally evaluates the rule set's current rules while keeping the pinned
	// selection (open_connections.go recheck semantics).
	matched := common.Must2(r.MatchRoute(domainContext("g1.test", pinnedEmpty)))
	if matched.GetOutboundTag() != "m1" {
		t.Fatalf("MatchRoute with old empty pin = %q, want m1", matched.GetOutboundTag())
	}
	// New unpinned PickRoute sees rev 2 rules and rev 2 selection (m2).
	assertRoutes(t, r, nil, map[string]string{"g1.test": "m2"})
}

// incarnationOnlyOHM implements featoutbound.Manager + TagIncarnation without listener notifications
// so tests can directly pin incarnation-mismatch detection on manual ReconcilePolicyAvailability.
type incarnationOnlyOHM struct {
	mu       sync.RWMutex
	handlers map[string]featoutbound.Handler
	incs     map[string]uint64
	nextInc  uint64
}

func (*incarnationOnlyOHM) Type() interface{} { return featoutbound.ManagerType() }
func (*incarnationOnlyOHM) Start() error      { return nil }
func (*incarnationOnlyOHM) Close() error      { return nil }
func (m *incarnationOnlyOHM) GetHandler(tag string) featoutbound.Handler {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.handlers[tag]
}
func (*incarnationOnlyOHM) GetDefaultHandler() featoutbound.Handler { return nil }
func (m *incarnationOnlyOHM) AddHandler(_ context.Context, h featoutbound.Handler) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextInc++
	m.handlers[h.Tag()] = h
	m.incs[h.Tag()] = m.nextInc
	return nil
}
func (m *incarnationOnlyOHM) RemoveHandler(_ context.Context, tag string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.handlers, tag)
	delete(m.incs, tag)
	return nil
}
func (*incarnationOnlyOHM) ListHandlers(context.Context) []featoutbound.Handler { return nil }
func (m *incarnationOnlyOHM) TagIncarnation(tag string) (uint64, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	inc, ok := m.incs[tag]
	return inc, ok
}

// Item 3 ABA concurrency regression: a concurrent RemoveHandler("node-b") + AddHandler("node-b")
// while r.mu is temporarily held must never collapse the two transitions into a no-op under the
// same groupGeneration. mutateMu serializes RemoveHandler's reconciliation ahead of AddHandler so
// RemoveHandler publishes blockTag at G+1 and AddHandler publishes node-b at G+2; per-tag
// incarnations additionally ensure ReconcilePolicyAvailability always detects a replaced handler.
func TestConcurrentRemoveAndAddHandlerPublishesBothF5Transitions(t *testing.T) {
	ohm, err := outbound.New(context.Background(), nil)
	common.Must(err)
	for _, tag := range []string{"freedom", "elarni-policy-block", "node-a", "node-b", "k1"} {
		common.Must(ohm.AddHandler(context.Background(), &recordingOutboundHandler{tag: tag}))
	}
	incBefore, ok := ohm.TagIncarnation("node-b")
	if !ok || incBefore == 0 {
		t.Fatalf("initial TagIncarnation(node-b) = (%d, %v), want (>0, true)", incBefore, ok)
	}
	own := &setDNS{answer: "10.0.0.1"}
	r := new(Router)
	common.Must(r.Init(context.Background(), policySetConfig(t, "10.0.0.0/8", "freedom"), own, ohm, nil))
	t.Cleanup(func() { _ = r.Close() })

	common.Must2(r.InstallPolicyGroups(PolicyConfig{
		Revision: 1, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{
			{Balancer: "g1", Member: "node-b", Members: []string{"node-a", "node-b"}},
			{Balancer: "g2", Member: "k1", Members: []string{"k1"}},
		},
	}))

	var recMu sync.Mutex
	var committed []routing.PolicyPinned
	policyReconciled = func(snap routing.PolicyPinned) {
		recMu.Lock()
		committed = append(committed, snap)
		recMu.Unlock()
	}
	t.Cleanup(func() { policyReconciled = nil })

	// 1. Hold r.mu so RemoveHandler("node-b")'s ReconcilePolicyAvailability callback blocks on r.mu
	//    after deleting node-b and releasing m.access.
	r.mu.Lock()
	unlocked := false
	defer func() {
		if !unlocked {
			r.mu.Unlock()
		}
	}()

	removeDone := make(chan error, 1)
	go func() {
		removeDone <- ohm.RemoveHandler(context.Background(), "node-b")
	}()

	// Wait deterministically until a goroutine is parked specifically on a sync.Mutex.Lock
	// whose direct non-runtime/non-sync caller frame is directCaller (and optional ancestor frames exist).
	waitGoroutineMutexWait := func(desc, directCaller string, ancestors ...string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		buf := make([]byte, 64*1024)
		for {
			n := runtime.Stack(buf, true)
			for n == len(buf) {
				buf = make([]byte, len(buf)*2)
				n = runtime.Stack(buf, true)
			}
			for _, g := range strings.Split(string(buf[:n]), "\n\n") {
				lines := strings.Split(g, "\n")
				if len(lines) < 3 || !strings.Contains(lines[0], "[sync.Mutex.Lock") {
					continue
				}
				// Find the first function frame outside runtime/sync/internal/sync: that is the
				// direct caller parked on sync.Mutex.Lock.
				caller := ""
				for i := 1; i < len(lines); i += 2 {
					fn := lines[i]
					if strings.HasPrefix(fn, "runtime.") ||
						strings.HasPrefix(fn, "sync.") ||
						strings.HasPrefix(fn, "internal/sync.") ||
						strings.HasPrefix(fn, "\t") {
						continue
					}
					caller = fn
					break
				}
				if !strings.Contains(caller, directCaller) {
					continue
				}
				matched := true
				for _, anc := range ancestors {
					if !strings.Contains(g, anc) {
						matched = false
						break
					}
				}
				if matched {
					return
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s to park on mutex\nstacks:\n%s", desc, string(buf[:n]))
			}
			runtime.Gosched()
		}
	}
	waitGoroutineMutexWait(
		"RemoveHandler reconciliation parked on r.mu",
		"(*Router).ReconcilePolicyAvailability(",
		"(*Manager).RemoveHandler(",
	)
	if ohm.GetHandler("node-b") != nil {
		t.Fatal("RemoveHandler had not deleted node-b before reconciliation")
	}

	// 2. Concurrent PickRoute observes the missing handler and fails closed to blockTag.
	midRoute := common.Must2(r.PickRoute(domainContext("g1.test", nil)))
	if midRoute.GetOutboundTag() != "elarni-policy-block" {
		t.Fatalf("concurrent PickRoute while node-b removed = %q, want elarni-policy-block", midRoute.GetOutboundTag())
	}

	// 3. Concurrent AddHandler("node-b") arrives while RemoveHandler is still waiting on r.mu.
	addEntered := make(chan struct{})
	addDone := make(chan error, 1)
	go func() {
		close(addEntered)
		addDone <- ohm.AddHandler(context.Background(), &recordingOutboundHandler{tag: "node-b"})
	}()
	<-addEntered

	// Wait deterministically until AddHandler is parked directly on m.mutateMu.Lock (never relying on sleep).
	waitGoroutineMutexWait("AddHandler parked on mutateMu", "(*Manager).AddHandler(")
	if ohm.GetHandler("node-b") != nil {
		t.Fatal("AddHandler overtook RemoveHandler before reconciliation completed")
	}
	select {
	case err := <-removeDone:
		t.Fatalf("RemoveHandler returned while r.mu was held: %v", err)
	case err := <-addDone:
		t.Fatalf("AddHandler returned while r.mu was held: %v", err)
	default:
	}

	// 4. Release r.mu: RemoveHandler publishes blockTag at G+1 (2), then AddHandler publishes node-b at G+2 (3).
	r.mu.Unlock()
	unlocked = true

	select {
	case err := <-removeDone:
		common.Must(err)
	case <-time.After(5 * time.Second):
		t.Fatal("RemoveHandler timed out after releasing r.mu")
	}
	select {
	case err := <-addDone:
		common.Must(err)
	case <-time.After(5 * time.Second):
		t.Fatal("AddHandler timed out after releasing r.mu")
	}

	recMu.Lock()
	gotCommitted := append([]routing.PolicyPinned(nil), committed...)
	recMu.Unlock()
	if len(gotCommitted) != 2 {
		t.Fatalf("reconcile commits = %d, want 2 (blockTag at G+1, node-b at G+2)", len(gotCommitted))
	}

	g1First, _ := gotCommitted[0].PolicySelection("g1")
	g2First, _ := gotCommitted[0].PolicySelection("g2")
	if g1First.Member != "node-b" || g1First.EffectiveTag != "elarni-policy-block" || g1First.Generation != 2 ||
		g2First.Generation != 1 || gotCommitted[0].PolicySequence() != 2 || gotCommitted[0].RouteGeneration() != 2 ||
		gotCommitted[0].RecoverySequence() != 0 {
		t.Fatalf("first transition (RemoveHandler) = g1:%+v g2:%+v pol:%d route:%d rec:%d",
			g1First, g2First, gotCommitted[0].PolicySequence(), gotCommitted[0].RouteGeneration(), gotCommitted[0].RecoverySequence())
	}

	g1Second, _ := gotCommitted[1].PolicySelection("g1")
	g2Second, _ := gotCommitted[1].PolicySelection("g2")
	if g1Second.Member != "node-b" || g1Second.EffectiveTag != "node-b" || g1Second.Generation != 3 ||
		g2Second.Generation != 1 || gotCommitted[1].PolicySequence() != 3 || gotCommitted[1].RouteGeneration() != 3 ||
		gotCommitted[1].RecoverySequence() != 0 || own.moves() != 0 {
		t.Fatalf("second transition (AddHandler) = g1:%+v g2:%+v pol:%d route:%d rec:%d dns:%d",
			g1Second, g2Second, gotCommitted[1].PolicySequence(), gotCommitted[1].RouteGeneration(), gotCommitted[1].RecoverySequence(), own.moves())
	}

	incAfter, ok := ohm.TagIncarnation("node-b")
	if !ok || incAfter <= incBefore {
		t.Fatalf("TagIncarnation(node-b) after re-add = (%d, %v), want > %d", incAfter, ok, incBefore)
	}
	if got, err := r.GetOverrideTarget("g1"); err != nil || got != "node-b" {
		t.Fatalf("GetOverrideTarget(g1) after ABA = (%q, %v), want node-b", got, err)
	}
	finalRoute := common.Must2(r.PickRoute(domainContext("g1.test", nil)))
	if pr := finalRoute.(routing.PolicyRoute); finalRoute.GetOutboundTag() != "node-b" ||
		pr.GroupGeneration() != 3 || pr.RouteGeneration() != 3 {
		t.Fatalf("final PickRoute(g1.test) = tag:%q groupGen:%d routeGen:%d, want node-b/3/3",
			finalRoute.GetOutboundTag(), pr.GroupGeneration(), pr.RouteGeneration())
	}

	// 5. Direct incarnation-change defense: even on a non-notifying incarnation provider where
	//    node-b is removed and re-added between reconciles, stale-incarnation traffic fails closed
	//    and ReconcilePolicyAvailability advances groupGeneration, policySequence, and routeGeneration.
	manualOHM := &incarnationOnlyOHM{
		handlers: make(map[string]featoutbound.Handler),
		incs:     make(map[string]uint64),
	}
	for _, tag := range []string{"elarni-policy-block", "node-b"} {
		common.Must(manualOHM.AddHandler(context.Background(), &recordingOutboundHandler{tag: tag}))
	}
	rManual := new(Router)
	common.Must(rManual.Init(context.Background(), policySetConfig(t, "10.0.0.0/8", "elarni-policy-block"), &setDNS{answer: "10.0.0.1"}, manualOHM, nil))
	t.Cleanup(func() { _ = rManual.Close() })
	common.Must2(rManual.InstallPolicyGroups(PolicyConfig{
		Revision: 1, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{{Balancer: "g1", Member: "node-b", Members: []string{"node-b"}}},
	}))
	assertRoutes(t, rManual, nil, map[string]string{"g1.test": "node-b"})

	// Remove + re-add node-b without reconciling: incarnation changed, so old snapshot fails closed.
	common.Must(manualOHM.RemoveHandler(context.Background(), "node-b"))
	common.Must(manualOHM.AddHandler(context.Background(), &recordingOutboundHandler{tag: "node-b"}))
	assertRoutes(t, rManual, nil, map[string]string{"g1.test": "elarni-policy-block"})
	if got, err := rManual.GetOverrideTarget("g1"); err != nil || got != "elarni-policy-block" {
		t.Fatalf("GetOverrideTarget(g1) on stale incarnation = (%q, %v), want elarni-policy-block", got, err)
	}

	// ReconcilePolicyAvailability sees liveIncarnation != choice.incarnation and advances F5 counters.
	reconciled := common.Must2(rManual.ReconcilePolicyAvailability())
	g1Rec, _ := reconciled.PolicySelection("g1")
	if g1Rec.EffectiveTag != "node-b" || g1Rec.Generation != 2 ||
		reconciled.PolicySequence() != 2 || reconciled.RouteGeneration() != 2 || reconciled.RecoverySequence() != 0 {
		t.Fatalf("incarnation reconcile = g1:%+v pol:%d route:%d rec:%d",
			g1Rec, reconciled.PolicySequence(), reconciled.RouteGeneration(), reconciled.RecoverySequence())
	}
	assertRoutes(t, rManual, nil, map[string]string{"g1.test": "node-b"})
}

func TestPickRouteHandlerRetryCoherenceAcrossReloadPublishingWithPolicy(t *testing.T) {
	ohm, err := outbound.New(context.Background(), nil)
	common.Must(err)
	common.Must(ohm.Start())
	for _, tag := range []string{"elarni-policy-block", "A", "B", "old-out", "srv-1", "srv-standby"} {
		common.Must(ohm.AddHandler(context.Background(), &recordingOutboundHandler{tag: tag}))
	}
	makeCfg := func(siteTarget, extraTarget string) *Config {
		siteDom, err := geodata.ParseDomainRules([]string{"site.test"}, geodata.Domain_Full)
		common.Must(err)
		extraDom, err := geodata.ParseDomainRules([]string{"extra.test"}, geodata.Domain_Full)
		common.Must(err)
		return &Config{
			DomainStrategy: Config_AsIs,
			BalancingRule: []*BalancingRule{
				{Tag: "g1", OutboundSelector: []string{"elarni-exact:elarni-policy-block"}},
				{Tag: "g2", OutboundSelector: []string{"elarni-exact:elarni-policy-block"}},
				{Tag: "servers", OutboundSelector: []string{"elarni-exact:srv-1"}},
			},
			Rule: []*RoutingRule{
				{RuleTag: "site", Domain: siteDom, TargetTag: &RoutingRule_BalancingTag{BalancingTag: siteTarget}},
				{RuleTag: "extra", Domain: extraDom, TargetTag: &RoutingRule_Tag{Tag: extraTarget}},
				{RuleTag: "rest", Networks: []net.Network{net.Network_TCP}, TargetTag: &RoutingRule_BalancingTag{BalancingTag: "servers"}},
			},
		}
	}
	r := new(Router)
	common.Must(r.Init(context.Background(), makeCfg("g1", "old-out"), &setDNS{answer: "10.0.0.1"}, ohm, nil))
	t.Cleanup(func() { _ = r.Close() })

	common.Must2(r.InstallPolicyGroups(PolicyConfig{
		Revision: 1, BlockTag: "elarni-policy-block",
		Groups: []PolicyGroupConfig{
			{Balancer: "g1", Member: "A", Members: []string{"A"}},
			{Balancer: "g2", Member: "B", Members: []string{"B"}},
		},
	}))

	// Pin a normal flow under rev 1 (site.test -> g1 -> A; g2 -> B).
	rev1Flow := r.Pin(context.Background())

	// Pause PickRouteHandler on attempt 1, then run ReloadPublishingWithPolicy that atomically
	// adds handlerD, removes old-out, redirects site.test -> g2, and updates g2 to select handlerD.
	began := make(chan struct{})
	release := make(chan struct{})
	var pausedOnce sync.Once
	decisionPinned = func() {
		pausedOnce.Do(func() {
			close(began)
			<-release
		})
	}
	t.Cleanup(func() { decisionPinned = nil })

	type pickResult struct {
		route   routing.Route
		handler featoutbound.Handler
		err     error
	}
	resCh := make(chan pickResult, 1)
	go func() {
		rt, h, err := r.PickRouteHandler(domainContext("site.test", routing.PinnedFromContext(rev1Flow)))
		resCh <- pickResult{route: rt, handler: h, err: err}
	}()
	<-began

	handlerD := &recordingOutboundHandler{tag: "D"}
	var replaced []featoutbound.Handler
	common.Must(r.ReloadPublishingWithPolicy(
		makeCfg("g2", "D"),
		nil,
		&PolicyConfig{
			Revision: 2, BlockTag: "elarni-policy-block",
			Groups: []PolicyGroupConfig{
				{Balancer: "g1", Member: "A", Members: []string{"A"}},
				{Balancer: "g2", Member: "D", Members: []string{"B", "D"}},
			},
		},
		func() {
			var rErr error
			replaced, rErr = ohm.ReplaceHandlers([]featoutbound.Handler{handlerD}, "old-out")
			common.Must(rErr)
		},
	))
	close(release)

	res := <-resCh
	decisionPinned = nil
	if res.err != nil {
		t.Fatalf("PickRouteHandler retry failed: %v", res.err)
	}
	pr := res.route.(routing.PolicyRoute)
	if res.route.GetOutboundTag() != "D" || res.handler != handlerD || pr.PolicyGroup() != "g2" || pr.RouteGeneration() != r.RouteGeneration() {
		t.Fatalf("PickRouteHandler retry mixed old/new state: tag=%q handler=%#v group=%q routeGen=%d want D/%#v/g2/%d",
			res.route.GetOutboundTag(), res.handler, pr.PolicyGroup(), pr.RouteGeneration(), handlerD, r.RouteGeneration())
	}
	if len(replaced) != 1 || replaced[0].Tag() != "old-out" {
		t.Fatalf("replaced handlers = %v, want [old-out]", replaced)
	}
	if sel, ok := r.PolicySelection("g2"); !ok || sel.EffectiveTag != "D" {
		t.Fatalf("post-publish g2 selection = (%+v, %v), want EffectiveTag=D", sel, ok)
	}

	// Verify a PinTo standby check keeps its explicit standby server pin across a concurrent
	// ReloadPublishingWithPolicy retry.
	standbyCtx, err := r.PinTo(context.Background(), "servers", "srv-standby", "")
	common.Must(err)
	began2 := make(chan struct{})
	release2 := make(chan struct{})
	var pausedOnce2 sync.Once
	decisionPinned = func() {
		pausedOnce2.Do(func() {
			close(began2)
			<-release2
		})
	}
	resCh2 := make(chan pickResult, 1)
	go func() {
		rt, h, err := r.PickRouteHandler(domainContext("fallback.test", routing.PinnedFromContext(standbyCtx)))
		resCh2 <- pickResult{route: rt, handler: h, err: err}
	}()
	<-began2
	handlerE := &recordingOutboundHandler{tag: "E"}
	common.Must(r.ReloadPublishingWithPolicy(
		makeCfg("g2", "E"),
		nil,
		&PolicyConfig{
			Revision: 3, BlockTag: "elarni-policy-block",
			Groups: []PolicyGroupConfig{
				{Balancer: "g1", Member: "A", Members: []string{"A"}},
				{Balancer: "g2", Member: "D", Members: []string{"B", "D"}},
			},
		},
		func() {
			_, rErr := ohm.ReplaceHandlers([]featoutbound.Handler{handlerE})
			common.Must(rErr)
		},
	))
	close(release2)

	res2 := <-resCh2
	decisionPinned = nil
	if res2.err != nil || res2.route.GetOutboundTag() != "srv-standby" || res2.handler == nil || res2.handler.Tag() != "srv-standby" {
		t.Fatalf("PinTo PickRouteHandler retry = (%v, %#v, %v), want srv-standby", res2.route, res2.handler, res2.err)
	}
}
