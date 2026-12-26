package dispatcher

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type recentHandler struct {
	tag    string
	config *serial.TypedMessage
}

func (h recentHandler) Start() error                              { return nil }
func (h recentHandler) Close() error                              { return nil }
func (h recentHandler) Tag() string                               { return h.tag }
func (h recentHandler) Dispatch(context.Context, *transport.Link) {}
func (h recentHandler) SenderSettings() *serial.TypedMessage      { return nil }
func (h recentHandler) ProxySettings() *serial.TypedMessage       { return h.config }

// blockingHandler has the firewall of a blackhole outbound (app/proxyman/outbound).
type blockingHandler struct{ recentHandler }

func (blockingHandler) Blocks() bool { return true }

func appContext(port net.Port, find func() (int, string, string, error)) *routing_session.Context {
	link := &routing_session.Context{
		Inbound:  &session.Inbound{Tag: "elarni-tun", Source: net.TCPDestination(net.LocalHostIP, port)},
		Outbound: &session.Outbound{Target: net.TCPDestination(net.DomainAddress("example.com"), 443)},
	}
	if find != nil {
		link.LookupProcess(find)
	}
	return link
}

// A per-app rule that follows normal routing sends the connection through a loopback outbound
// and routes it again; the list shows it once, with the app the first decision found and the
// outbound the last one chose.
func TestRecentConnectionsJoinARoutedAgainConnection(t *testing.T) {
	dispatcher := &DefaultDispatcher{}
	recent := &dispatcher.recent
	recent.reset()
	reentry := recentHandler{"elarni-apps-0", &serial.TypedMessage{Type: "xray.proxy.loopback.Config"}}
	direct := recentHandler{"elarni-direct", &serial.TypedMessage{Type: "xray.proxy.freedom.Config"}}
	block := blockingHandler{recentHandler{"elarni-block", &serial.TypedMessage{Type: "xray.proxy.freedom.Config"}}}
	proxy := recentHandler{"elarni-proxy", nil}
	destination := net.TCPDestination(net.ParseAddress("192.0.2.1"), 443)

	found := appContext(50000, func() (int, string, string, error) { return 42, "claude", "/opt/claude/claude", nil })
	found.NoteProcessAncestor("/opt/claude/launcher")
	recent.recordOwned(7, found, destination, reentry, "elarni-per-app-listed", routing.FlowOwnership{})
	recent.recordOwned(7, appContext(50000, nil), destination, proxy, "", routing.FlowOwnership{})
	recent.recordOwned(8, appContext(50001, func() (int, string, string, error) { return 0, "", "", errors.New("not found") }), destination, block, "elarni-per-app-other", routing.FlowOwnership{})
	recent.recordOwned(9, appContext(50002, nil), destination, direct, "", routing.FlowOwnership{})
	// The core's own traffic has no source.
	recent.recordOwned(10, &routing_session.Context{Inbound: &session.Inbound{Tag: "elarni-dns-client"}}, destination, direct, "", routing.FlowOwnership{})

	epoch, seq, entries := dispatcher.RecentConnections(0)
	if epoch == 0 || seq != 4 || len(entries) != 3 {
		t.Fatalf("epoch %d seq %d entries %+v", epoch, seq, entries)
	}
	joined := entries[0]
	if joined.Key != 1 || joined.Seq != 2 || joined.Owner != "found" || joined.PID != 42 || joined.Path != "/opt/claude/claude" ||
		joined.Outbound != "elarni-proxy" || joined.Kind != "proxy" || joined.Host != "example.com" || joined.Port != 443 ||
		joined.Network != "tcp" || len(joined.Rules) != 1 || joined.Rules[0] != "elarni-per-app-listed" ||
		joined.Via != "/opt/claude/launcher" {
		t.Fatalf("joined %+v", joined)
	}
	if unknown := entries[1]; unknown.Owner != "unknown" || unknown.Kind != "block" || unknown.Name != "" {
		t.Fatalf("unknown owner %+v", unknown)
	}
	if unchecked := entries[2]; unchecked.Owner != "" || unchecked.Kind != "direct" || unchecked.Rules != nil {
		t.Fatalf("no lookup %+v", unchecked)
	}
	if _, _, later := dispatcher.RecentConnections(seq); len(later) != 0 {
		t.Fatalf("nothing changed after %d: %+v", seq, later)
	}
}

// A destination without a name is listed as the bare address: every reader adds the brackets
// an IPv6 address needs before its port, and the list desktop builds on its own is bare too.
func TestRecentConnectionsListABareAddress(t *testing.T) {
	var recent recentConnections
	recent.reset()
	direct := recentHandler{"elarni-direct", &serial.TypedMessage{Type: "xray.proxy.freedom.Config"}}
	for id, address := range []string{"2001:db8::1", "192.0.2.1"} {
		link := &routing_session.Context{Inbound: &session.Inbound{Tag: "elarni-tun", Source: net.TCPDestination(net.LocalHostIP, net.Port(50000+id))}}
		recent.recordOwned(uint32(id+1), link, net.TCPDestination(net.ParseAddress(address), 443), direct, "", routing.FlowOwnership{})
		if host := recent.entries[id].Host; host != address {
			t.Fatalf("%s is listed as %s", address, host)
		}
	}
}

// The list keeps the newest connections; a connection routed again after older ones were
// dropped still finds its entry, and dropped ones stop waiting.
func TestRecentConnectionsKeepTheNewest(t *testing.T) {
	dispatcher := &DefaultDispatcher{}
	recent := &dispatcher.recent
	recent.reset()
	reentry := recentHandler{"elarni-apps-0", &serial.TypedMessage{Type: "xray.proxy.loopback.Config"}}
	direct := recentHandler{"elarni-direct", &serial.TypedMessage{Type: "xray.proxy.freedom.Config"}}
	destination := net.UDPDestination(net.ParseAddress("192.0.2.1"), 53)
	const total = recentCapacity*2 + 17
	for id := uint32(1); id <= total; id++ {
		recent.recordOwned(id, appContext(net.Port(id), nil), destination, reentry, "", routing.FlowOwnership{})
	}
	if len(recent.entries) != recentCapacity || len(recent.reentered) != recentCapacity {
		t.Fatalf("%d entries, %d wait to be routed again", len(recent.entries), len(recent.reentered))
	}
	// The oldest kept connection and the newest, routed again.
	oldest := uint32(total - recentCapacity + 1)
	recent.recordOwned(oldest, appContext(net.Port(oldest), nil), destination, direct, "", routing.FlowOwnership{})
	recent.recordOwned(total, appContext(net.Port(total), nil), destination, direct, "", routing.FlowOwnership{})
	_, _, entries := dispatcher.RecentConnections(0)
	if len(entries) != recentCapacity {
		t.Fatalf("%d entries", len(entries))
	}
	for i, key := range []uint64{uint64(oldest), total} {
		if got := entries[len(entries)-2+i]; got.Key != key || got.Kind != "direct" || got.Network != "udp" {
			t.Fatalf("routed again %d: %+v", key, got)
		}
	}
	// A dropped connection starts a new entry, which drops the oldest.
	recent.recordOwned(1, appContext(1, nil), destination, direct, "", routing.FlowOwnership{})
	_, _, entries = dispatcher.RecentConnections(0)
	if newest := entries[len(entries)-1]; len(entries) != recentCapacity || newest.Key != total+1 || newest.Kind != "direct" {
		t.Fatalf("%d entries, newest %+v", len(entries), newest)
	}
	for _, entry := range entries {
		if entry.Key == uint64(oldest) {
			t.Fatalf("the oldest stayed: %+v", entry)
		}
	}
	if len(recent.reentered) != recentCapacity-2 {
		t.Fatalf("%d wait to be routed again", len(recent.reentered))
	}
}

// Policy ownership is recorded immutably at dispatch time (including across loopback re-entry),
// internal balancer tags never serialize to JSON, and probe traffic is strictly excluded from
// recent connection history.
func TestRecentConnectionsCapturePolicyOwnershipAndExcludeProbes(t *testing.T) {
	f := newOpenFixture(t)
	f.handlers.handlers["elarni-apps-0"] = &reentryHandler{tag: "elarni-apps-0", d: f.d}
	f.handlers.handlers["elarni-policy-client-a"] = recentHandler{"elarni-policy-client-a", nil}
	f.handlers.handlers["elarni-policy-client-b"] = recentHandler{"elarni-policy-client-b", nil}
	f.handlers.handlers["elarni-policy-block"] = blockingHandler{recentHandler{"elarni-policy-block", &serial.TypedMessage{Type: "xray.proxy.freedom.Config"}}}
	cfg := &router.Config{
		BalancingRule: []*router.BalancingRule{
			{Tag: "elarni-policy-g1-secret", OutboundSelector: []string{"none"}},
			{Tag: "elarni-policy-g2-blocked", OutboundSelector: []string{"none"}},
		},
		Rule: []*router.RoutingRule{
			fromPort("elarni-per-app-listed-0", 52001, "elarni-apps-0"),
			fromPortBalancer("r-g1-reentry", 52001, "elarni-policy-g1-secret"),
			fromPortBalancer("r-g2-blocked", 52002, "elarni-policy-g2-blocked"),
		},
	}
	common.Must(f.router.ReloadRules(cfg, false))
	common.Must2(f.router.InstallPolicyGroups(router.PolicyConfig{
		Revision: 42,
		BlockTag: "elarni-policy-block",
		Groups: []router.PolicyGroupConfig{
			{Balancer: "elarni-policy-g1-secret", Member: "elarni-policy-client-a", Members: []string{"elarni-policy-client-a", "elarni-policy-client-b"}},
			{Balancer: "elarni-policy-g2-blocked", Member: "", Members: []string{"elarni-policy-client-a"}},
		},
	}))

	dispatchOne := func(port net.Port, probe bool) {
		ctx := c.ContextWithID(context.Background(), session.NewID())
		ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "elarni-tun", Source: net.TCPDestination(net.LocalHostIP, port)})
		if probe {
			ctx = session.ContextWithProbe(ctx)
		}
		uR, uW := pipe.New(pipe.WithoutSizeLimit())
		dR, dW := pipe.New(pipe.WithoutSizeLimit())
		common.Interrupt(uW)
		common.Interrupt(dR)
		common.Must(f.d.DispatchLink(ctx, openTarget, &transport.Link{Reader: uR, Writer: dW}))
	}

	// Flow 1: loopback re-entry into G1 (gen 1 -> client-a), then switch G1 -> client-b (gen 2),
	// then Flow 2 (G1 gen 2), Flow 3 (blocked G2), and a probe (must be excluded).
	dispatchOne(52001, false)
	common.Must2(f.router.UpdatePolicySelections([]router.PolicySelectionUpdate{{Balancer: "elarni-policy-g1-secret", Member: "elarni-policy-client-b"}}))
	dispatchOne(52001, false)
	dispatchOne(52002, false)
	dispatchOne(52001, true) // probe: excluded!

	_, _, entries := f.d.RecentConnections(0)
	if len(entries) != 3 {
		t.Fatalf("got %d recent entries, want 3 (probe excluded): %+v", len(entries), entries)
	}
	first, second, blocked := entries[0], entries[1], entries[2]
	if first.Outbound != "elarni-policy-client-a" || first.PolicyGroup != "elarni-policy-g1-secret" ||
		first.PolicyGroupGeneration != 1 || first.PolicyRevision != 42 || first.PolicyRuleTag != "r-g1-reentry" ||
		len(first.Rules) != 2 ||
		first.Rules[0] != "elarni-per-app-listed-0" || first.Rules[1] != "r-g1-reentry" {
		t.Fatalf("first entry lost immutable dispatch ownership: %+v", first)
	}
	if second.Outbound != "elarni-policy-client-b" || second.PolicyGroupGeneration != 2 || second.PolicyRevision != 42 ||
		second.PolicyRouteGeneration <= first.PolicyRouteGeneration {
		t.Fatalf("second entry unexpected: %+v", second)
	}
	if blocked.Outbound != "elarni-policy-block" || blocked.Kind != "block" ||
		blocked.PolicyGroup != "elarni-policy-g2-blocked" || blocked.PolicyGroupGeneration != 1 || blocked.PolicyRevision != 42 {
		t.Fatalf("blocked entry unexpected: %+v", blocked)
	}

	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "elarni-policy-g1-secret") || strings.Contains(string(raw), "elarni-policy-g2-blocked") {
		t.Fatalf("RecentConnection JSON leaked internal PolicyGroup balancer tag: %s", raw)
	}
}
