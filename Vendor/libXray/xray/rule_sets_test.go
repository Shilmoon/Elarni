package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/router"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	featuredns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
)

// Elarni: a backup server whose tunnel would run under other rules and another DNS stands behind
// the selected one: the core starts with a rule set for it (rule_sets.go), and a move to it
// changes the server, the rules and the DNS in one step.
//
// setsCore is a core with two servers. Under the tunnel's own rules "direct.test" goes to its
// own outbound and the rest to the servers, of which "a" is in use. The server "b" has the rule
// set "other": there "moved.test" goes direct and the rest, "direct.test" too, to the servers.
// The outbound of "b" names its server, and only the DNS of its own rule set knows where that
// is: the DNS of the tunnel's own rules gives an address nothing listens at. The name is the
// fixture's own: what the core's DNS answered is remembered for the whole process.
type setsCore struct {
	failoverCore
	server string
	// More rules of the tunnel's own, as a change of the per-app rules adds them.
	more []any
}

func setRouting(direct, member string, more ...any) map[string]any {
	rules := []any{map[string]any{"type": "field", "inboundTag": []string{"in"}, "domain": []string{"full:" + direct}, "outboundTag": "direct"}}
	rules = append(rules, more...)
	rules = append(rules, map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"})
	return map[string]any{"domainStrategy": "AsIs", "rules": rules,
		"balancers": []any{map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:" + member}}}}
}

// setDNS is a DNS that knows the server of "b" from its hosts; its name server is asked nothing.
func (c *setsCore) setDNS(tag, serverAt string) map[string]any {
	return map[string]any{"tag": tag, "servers": []string{"192.0.2.53"}, "hosts": map[string]any{c.server: serverAt}}
}

func (c *setsCore) otherSet(more ...any) map[string]any {
	return map[string]any{"name": "other", "members": []string{"b"}, "routing": setRouting("moved.test", "b", more...),
		"dns": c.setDNS("dns-other", "127.0.0.1")}
}

// config is the core's configuration with the rule sets and the start it names, when it does.
func (c *setsCore) config(start map[string]any, sets ...any) string {
	_, port, err := xnet.SplitHostPort(c.b.address)
	if err != nil {
		c.t.Fatal(err)
	}
	config := map[string]any{
		"log":    map[string]any{"loglevel": "none"},
		"policy": map[string]any{"levels": map[string]any{"0": map[string]any{"downlinkOnly": 0}}},
		"inbounds": []any{map[string]any{"tag": "in", "listen": "127.0.0.1", "port": c.port, "protocol": "socks",
			"settings": map[string]any{"auth": "noauth"}}},
		"outbounds": []any{
			map[string]any{"tag": "a", "protocol": "freedom", "settings": map[string]any{"redirect": c.a.address}},
			map[string]any{"tag": "b", "protocol": "freedom", "settings": map[string]any{"redirect": c.server + ":" + port, "domainStrategy": "UseIP"}},
			map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"redirect": c.side.address}},
			map[string]any{"tag": "dns-out", "protocol": "dns"},
			map[string]any{"tag": "block", "protocol": "blackhole"},
		},
		"routing": setRouting("direct.test", "a", c.more...),
		"dns":     c.setDNS("dns-own", "127.0.0.9"),
	}
	if len(sets) != 0 || start != nil {
		section := map[string]any{"sets": sets}
		if start != nil {
			section["start"] = start
		}
		config["elarniRuleSets"] = section
	}
	raw, err := json.Marshal(config)
	if err != nil {
		c.t.Fatal(err)
	}
	return string(raw)
}

func newSetsCore(t *testing.T) *setsCore {
	t.Helper()
	c := &setsCore{failoverCore: failoverCore{t: t, port: freePort(t), a: newFailoverServer(t, "a"), b: newFailoverServer(t, "b"),
		side: newFailoverServer(t, "side")}}
	c.server = fmt.Sprintf("b-server-%d.test", c.port)
	t.Cleanup(func() { _ = StopXray() })
	return c
}

// run starts the core with the rule sets and the start its configuration names.
func (c *setsCore) run(start map[string]any, sets ...any) *setsCore {
	c.t.Helper()
	if err := RunXrayFromJSON(c.config(start, sets...)); err != nil {
		c.t.Fatal(err)
	}
	return c
}

func (c *setsCore) get(host string) string {
	return c.fetch(host, "/", 5*time.Second)
}

func (c *setsCore) router() *router.Router {
	return runningCore().(*core.Instance).GetFeature(routing.RouterType()).(*router.Router)
}

func (c *setsCore) dns() *appdns.DNS {
	return runningCore().(*core.Instance).GetFeature(featuredns.ClientType()).(*appdns.DNS)
}

func (c *setsCore) status() RuleSetsStatus {
	c.t.Helper()
	status, running := ReadRuleSets()
	if !running {
		c.t.Fatal("the core reports no rule sets: it is not running")
	}
	return status
}

func TestACoreStartsWithTheRuleSetsOfItsBackups(t *testing.T) {
	c := newSetsCore(t)
	c.run(nil, c.otherSet())
	status := c.status()
	if !slices.Equal(status.Installed, []string{"other"}) || len(status.Omitted) != 0 || status.Core == "" {
		t.Fatalf("the core reports %+v, want the rule set \"other\" installed", status)
	}
	// Until a move names it, a rule set routes nothing.
	if direct, moved := c.get("direct.test"), c.get("moved.test"); direct != "side" || moved != "a" {
		t.Fatalf("under the tunnel's own rules direct.test went to %q and moved.test to %q", direct, moved)
	}
	if _, err := c.router().Select("elarni-failover", "b", "other"); err != nil {
		t.Fatal(err)
	}
	// Its rules decide, and its DNS finds its server.
	if direct, moved := c.get("direct.test"), c.get("moved.test"); direct != "b" || moved != "side" {
		t.Fatalf("under the rule set of the server \"b\" direct.test went to %q and moved.test to %q", direct, moved)
	}
	if status := c.status(); status.Set != "other" || status.Member != "b" || status.Balancer != "elarni-failover" || status.Seq == 0 {
		t.Fatalf("after the move the core reports %+v", status)
	}
	if _, err := c.router().Select("elarni-failover", "a", ""); err != nil {
		t.Fatal(err)
	}
	if direct, moved := c.get("direct.test"), c.get("moved.test"); direct != "side" || moved != "a" {
		t.Fatalf("back under the tunnel's own rules direct.test went to %q and moved.test to %q", direct, moved)
	}
	// Each core is another one to whoever kept what the last one reported.
	first := status.Core
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
	if _, running := ReadRuleSets(); running {
		t.Fatal("a stopped core reports rule sets")
	}
	c.run(nil)
	if status := c.status(); status.Core == first || len(status.Installed) != 0 {
		t.Fatalf("the next core reports %+v, the one before it was %q", status, first)
	}
}

// A rule set that cannot be installed is left out, with a reason, and nothing of it stays: its
// name is free for one that can be. The tunnel starts all the same, with the rule sets that can.
func TestARuleSetThatCannotBeInstalledIsLeftOut(t *testing.T) {
	c := newSetsCore(t)
	forwarded := map[string]any{"dns-out": map[string]any{"address": "127.0.0.1", "port": 5353}}
	unbuilt := map[string]any{"name": "unbuilt", "dns": c.setDNS("dns-unbuilt", "127.0.0.1"), "routing": setRouting("moved.test", "b",
		map[string]any{"type": "field", "ip": []string{"not an address"}, "outboundTag": "direct"})}
	// Its rules are built, and name a balancer it does not have: that shows when its DNS and its
	// settings of the DNS outbound are made.
	unrouted := map[string]any{"name": "late", "dns": c.setDNS("dns-unrouted", "127.0.0.1"), "dnsOutbounds": forwarded,
		"routing": setRouting("moved.test", "b", map[string]any{"type": "field", "domain": []string{"full:lost.test"}, "balancerTag": "missing"})}
	misnamed := map[string]any{"name": "misnamed", "dns": c.setDNS("dns-misnamed", "127.0.0.1"), "routing": setRouting("moved.test", "b"),
		"dnsOutbounds": map[string]any{"direct": map[string]any{}}}
	late := map[string]any{"name": "late", "dns": c.setDNS("dns-late", "127.0.0.1"), "dnsOutbounds": forwarded,
		"routing": setRouting("moved.test", "b")}
	// A server has one rule set, and a rule set only servers the core has.
	taken := map[string]any{"name": "taken", "members": []string{"direct", "b"}, "dns": c.setDNS("dns-taken", "127.0.0.1"),
		"routing": setRouting("moved.test", "b")}
	unmanned := map[string]any{"name": "unmanned", "members": []string{"gone"}, "dns": c.setDNS("dns-unmanned", "127.0.0.1"),
		"routing": setRouting("moved.test", "b")}
	c.run(nil, unbuilt, c.otherSet(), unrouted, c.otherSet(), map[string]any{"name": "", "routing": setRouting("moved.test", "b")},
		misnamed, late, taken, unmanned, map[string]any{"name": "unruled", "dns": c.setDNS("dns-unruled", "127.0.0.1")}, "not a rule set")
	status := c.status()
	if !slices.Equal(status.Installed, []string{"other", "late"}) {
		t.Fatalf("the core installed %v, want \"other\" and the second \"late\"", status.Installed)
	}
	var omitted []string
	for _, left := range status.Omitted {
		if left.Reason == "" {
			t.Errorf("the rule set %q was left out without a reason", left.Name)
		}
		omitted = append(omitted, left.Name)
	}
	if !slices.Equal(omitted, []string{"unbuilt", "late", "other", "", "misnamed", "taken", "unmanned", "unruled", ""}) {
		t.Fatalf("the core left out %q", omitted)
	}
	// Installed rule sets can be selected; omitted ones cannot.
	for _, name := range []string{"other", "late"} {
		if _, err := c.router().Select("elarni-failover", "b", name); err != nil {
			t.Errorf("installed rule set %q could not be selected: %v", name, err)
		}
	}
	if _, err := c.router().Select("elarni-failover", "a", ""); err != nil {
		t.Fatalf("restoring primary rule set failed: %v", err)
	}
	for _, name := range []string{"unbuilt", "misnamed", "taken", "unmanned", "unruled"} {
		if _, err := c.router().Select("elarni-failover", "b", name); err == nil {
			t.Errorf("omitted rule set %q is still held by the router", name)
		}
	}
	// A real listener sharing a tag with an installed standby DNS view is not treated as internal DNS.
	for _, tag := range []string{"dns-other", "dns-late"} {
		if c.dns().IsOwnLink(session.ContextWithInbound(context.Background(), &session.Inbound{Tag: tag})) {
			t.Errorf("inbound tag %q collided with standby DNS view in IsOwnLink", tag)
		}
	}
	if direct, moved := c.get("direct.test"), c.get("moved.test"); direct != "side" || moved != "a" {
		t.Fatalf("the tunnel sends direct.test to %q and moved.test to %q", direct, moved)
	}
	// What cannot be read as rule sets at all is no configuration.
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
	unread := strings.Replace(c.config(nil, c.otherSet()), `"sets":[`, `"sets":"all",[`, 1)
	if err := RunXrayFromJSON(unread); err == nil || !strings.HasPrefix(err.Error(), "xray_config_invalid") {
		t.Fatalf("a configuration whose rule sets cannot be read: %v", err)
	}
}

// The configuration names the server the tunnel starts on, with its rule set: they are in use
// before the first connection is taken, with no selector.
func TestACoreStartsOnTheServerItsConfigurationNames(t *testing.T) {
	c := newSetsCore(t)
	c.run(map[string]any{"balancer": "elarni-failover", "member": "b", "set": "other"}, c.otherSet())
	if direct, moved := c.get("direct.test"), c.get("moved.test"); direct != "b" || moved != "side" {
		t.Fatalf("a core that starts on \"b\" sent direct.test to %q and moved.test to %q", direct, moved)
	}
	if status := c.status(); status.Member != "b" || status.Set != "other" || status.Seq == 0 || status.StartRefused != "" {
		t.Fatalf("the core reports %+v, it started on \"b\" under \"other\"", status)
	}
	// A start it cannot make costs the tunnel nothing: it starts as it would without one.
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
	c.run(map[string]any{"balancer": "elarni-failover", "member": "b", "set": "missing"}, c.otherSet())
	if status := c.status(); status.StartRefused == "" || status.Seq != 0 {
		t.Fatalf("the core reports %+v, it could not start on a rule set it lacks", status)
	}
	if direct, moved := c.get("direct.test"), c.get("moved.test"); direct != "side" || moved != "a" {
		t.Fatalf("without the start it names the tunnel sent direct.test to %q and moved.test to %q", direct, moved)
	}
	// Nor does it start on a server it has no outbound for: its traffic would go nowhere.
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
	c.run(map[string]any{"balancer": "elarni-failover", "member": "gone", "set": ""}, c.otherSet())
	if status := c.status(); status.StartRefused == "" || status.Seq != 0 {
		t.Fatalf("the core reports %+v, it could not start on a server it does not have", status)
	}
	if moved := c.get("moved.test"); moved != "a" {
		t.Fatalf("without the start it names the tunnel sent moved.test to %q", moved)
	}
}

// startSelector starts the selector with the servers. Which rule set each one's is, the core
// knows from its configuration.
func (c *setsCore) startSelector(members ...string) error {
	return startFailover(FailoverSpec{Balancer: "elarni-failover", Members: members,
		Targets: []FailoverTarget{{URL: "http://probe.test/"}}}, testFailoverTimings())
}

// The selector moves to a backup under that backup's own rules and DNS, and back. It checks the
// backup while the selected server is in use by a connection that goes as the backup's traffic
// will: under the rules in use here its server would not be found.
func TestFailoverMovesToABackupUnderItsOwnRulesAndDNS(t *testing.T) {
	c := newSetsCore(t)
	c.run(nil, c.otherSet())
	if err := c.startSelector("a", "b"); err != nil {
		t.Fatal(err)
	}
	if direct, moved := c.get("direct.test"), c.get("moved.test"); direct != "side" || moved != "a" {
		t.Fatalf("on the selected server direct.test went to %q and moved.test to %q", direct, moved)
	}
	c.a.silent.Store(true)
	go c.get("moved.test") // traffic that waits for the server
	status := waitFailover(t, "move to the backup", func(status FailoverStatus) bool { return status.Active == "b" })
	sets := map[string]string{}
	for _, member := range status.Members {
		sets[member.Tag] = member.Set
	}
	if sets["a"] != "" || sets["b"] != "other" {
		t.Fatalf("the selector reports the rule sets %v of its servers", sets)
	}
	// What looked for the backup's server while it stood by was no answer to an app.
	if c.dns().Answered(c.server, xnet.ParseAddress("127.0.0.1").IP()) {
		t.Error("the check of a server that stood by was recorded as an answer to an app")
	}
	if direct, moved := c.get("direct.test"), c.get("moved.test"); direct != "b" || moved != "side" {
		t.Fatalf("on the backup direct.test went to %q and moved.test to %q", direct, moved)
	}
	if status := c.status(); status.Set != "other" || status.Member != "b" {
		t.Fatalf("the core reports %+v after the move", status)
	}
	// And back, when the backup fails and the selected server answers again.
	c.a.silent.Store(false)
	c.b.silent.Store(true)
	go c.get("direct.test")
	waitFailover(t, "move back", func(status FailoverStatus) bool { return status.Active == "a" })
	if direct, moved := c.get("direct.test"), c.get("moved.test"); direct != "side" || moved != "a" {
		t.Fatalf("back on the selected server direct.test went to %q and moved.test to %q", direct, moved)
	}
}

// A selector that starts on a core that is on a backup already takes it up: the tunnel started
// there, as its configuration said, and its traffic is not sent back to the first server.
func TestFailoverTakesUpTheServerTheCoreStartedOn(t *testing.T) {
	c := newSetsCore(t)
	c.run(map[string]any{"balancer": "elarni-failover", "member": "b", "set": "other"}, c.otherSet())
	before := c.status().Seq
	if err := c.startSelector("a", "b"); err != nil {
		t.Fatal(err)
	}
	status, _ := ReadFailover()
	if status.Active != "b" || status.Switches != 0 {
		t.Fatalf("the selector began with %+v, the core started on \"b\"", status)
	}
	if after := c.status(); after.Seq != before || after.Member != "b" {
		t.Fatalf("the start of the selector moved the tunnel: %+v, it was at the move %d", after, before)
	}
	if direct := c.get("direct.test"); direct != "b" {
		t.Fatalf("with the selector started direct.test went to %q", direct)
	}
	// Only as the core started: a server the tunnel was moved to since is what an earlier selector
	// left, and the next one begins with the first server, as it ever did.
	StopFailover()
	if _, err := c.router().Select("elarni-failover", "b", "other"); err != nil {
		t.Fatal(err)
	}
	if err := c.startSelector("a", "b"); err != nil {
		t.Fatal(err)
	}
	if status, _ := ReadFailover(); status.Active != "a" {
		t.Fatalf("a selector that follows a move began with %+v", status)
	}
	if direct, moved := c.get("direct.test"), c.get("moved.test"); direct != "side" || moved != "a" {
		t.Fatalf("on the first server direct.test went to %q and moved.test to %q", direct, moved)
	}
}

// The server the core started on is taken up as the selector knows it: one that is here under
// other rules than the core runs it by is not the server in use.
func TestFailoverDoesNotTakeUpAServerUnderOtherRulesThanItsOwn(t *testing.T) {
	c := newSetsCore(t)
	c.run(map[string]any{"balancer": "elarni-failover", "member": "b", "set": ""}, c.otherSet())
	if direct := c.get("direct.test"); direct != "side" {
		t.Fatalf("the core started on \"b\" under the tunnel's own rules, and direct.test went to %q", direct)
	}
	if err := c.startSelector("a", "direct", "b"); err != nil {
		t.Fatal(err)
	}
	if status, _ := ReadFailover(); status.Active != "a" {
		t.Fatalf("the selector began with %+v", status)
	}
	if status := c.status(); status.Set != "" || status.Member != "a" {
		t.Fatalf("the core reports %+v, the selector began with the first server under the tunnel's own rules", status)
	}
}

// A server whose rule set the core left out is none the selector can move to: under the tunnel's
// own rules it would not be the server its tunnel is. It is left out, and a selector with no
// server to move to is refused.
func TestFailoverLeavesOutAServerWhoseRuleSetTheCoreLeftOut(t *testing.T) {
	c := newSetsCore(t)
	unbuilt := map[string]any{"type": "field", "ip": []string{"not an address"}, "outboundTag": "direct"}
	c.run(nil, c.otherSet(unbuilt))
	if status := c.status(); len(status.Installed) != 0 || len(status.Omitted) != 1 {
		t.Fatalf("the core reports %+v, want the rule set left out", status)
	}
	if err := c.startSelector("a", "b"); err == nil || err.Error() != "failover_invalid" {
		t.Fatalf("a selector whose only backup has no rule set here: %v", err)
	}
	if err := c.startSelector("a", "b", "direct"); err != nil {
		t.Fatal(err)
	}
	status, _ := ReadFailover()
	var tags []string
	for _, member := range status.Members {
		tags = append(tags, member.Tag)
	}
	if !slices.Equal(tags, []string{"a", "direct"}) {
		t.Fatalf("the selector works with %v, want the servers whose rule sets the core holds", tags)
	}
	StopFailover()
	if _, err := c.router().Select("elarni-failover", "b", ""); err != nil {
		t.Fatal(err)
	}
	// The first server is the one in use: without its rule set there is nothing to start from.
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
	first := c.otherSet(unbuilt)
	first["members"] = []string{"a"}
	c.run(nil, first)
	if err := c.startSelector("a", "direct"); err == nil || err.Error() != "failover_invalid" {
		t.Fatalf("a selector started on a server whose rule set the core left out: %v", err)
	}
}

// to is a rule that sends a name to an outbound, as a per-app rule sends an app.
func to(name, outbound string) map[string]any {
	return map[string]any{"type": "field", "inboundTag": []string{"in"}, "domain": []string{"full:" + name}, "outboundTag": outbound}
}

// A change of the per-app rules changes the rules of every rule set, and the running core takes
// them all in one step, without a restart, on the server it is on: the rule set in use routes by
// its new rules at once, and the others when the tunnel moves to them.
func TestAReloadReplacesTheRulesOfEveryRuleSet(t *testing.T) {
	c := newSetsCore(t)
	start := map[string]any{"balancer": "elarni-failover", "member": "b", "set": "other"}
	// A rule set that was left out stays left out, and its rules change with the others. It has the
	// name of the one the core holds, and comes before it.
	unrouted := func(more ...any) map[string]any {
		return map[string]any{"name": "other", "dns": c.setDNS("dns-unrouted", "127.0.0.1"), "routing": setRouting("moved.test", "b",
			append([]any{map[string]any{"type": "field", "domain": []string{"full:lost.test"}, "balancerTag": "missing"}}, more...)...)}
	}
	c.run(start, unrouted(), c.otherSet())
	before := c.status()
	if added, moved := c.get("added.test"), c.get("direct.test"); added != "b" || moved != "b" {
		t.Fatalf("on the backup added.test went to %q and direct.test to %q", added, moved)
	}
	c.more = []any{to("added.test", "direct")}
	// The server a core would start on is no part of a change: this one runs.
	if err := ReloadRouting(c.config(nil, unrouted(to("added.test", "direct")), c.otherSet(to("added.test", "direct")))); err != nil {
		t.Fatalf("a change of the rules of every rule set: %v", err)
	}
	if added, moved := c.get("added.test"), c.get("direct.test"); added != "side" || moved != "b" {
		t.Fatalf("after the change added.test went to %q and direct.test to %q on the backup", added, moved)
	}
	after := c.status()
	if after.Seq != before.Seq || after.Member != "b" || after.Set != "other" || after.Core != before.Core ||
		!slices.Equal(after.Installed, []string{"other"}) || len(after.Omitted) != 1 {
		t.Fatalf("the change left the core at %+v, it was at %+v", after, before)
	}
	if _, err := c.router().Select("elarni-failover", "a", ""); err != nil {
		t.Fatal(err)
	}
	if added, direct, moved := c.get("added.test"), c.get("direct.test"), c.get("moved.test"); added != "side" || direct != "side" || moved != "a" {
		t.Fatalf("under the tunnel's own new rules added.test went to %q, direct.test to %q and moved.test to %q", added, direct, moved)
	}
	// A change of the tunnel's own rules alone is taken too: the rule sets keep theirs.
	c.more = nil
	if err := ReloadRouting(c.config(nil, unrouted(to("added.test", "direct")), c.otherSet(to("added.test", "direct")))); err != nil {
		t.Fatalf("a change of the tunnel's own rules: %v", err)
	}
	if added := c.get("added.test"); added != "a" {
		t.Fatalf("with the rule taken away added.test went to %q", added)
	}
	if _, err := c.router().Select("elarni-failover", "b", "other"); err != nil {
		t.Fatal(err)
	}
	if added := c.get("added.test"); added != "side" {
		t.Fatalf("under the rule set, which kept its rule, added.test went to %q", added)
	}
}

// What a rule set is beside its rules is fixed when the core starts: its DNS, its settings of the
// DNS outbounds, and which rule sets there are. A change of those needs a restart, and one whose
// rules cannot be built is refused; either way nothing is changed, the tunnel's own rules neither.
func TestAReloadThatChangesMoreThanTheRulesOfARuleSetChangesNothing(t *testing.T) {
	c := newSetsCore(t)
	c.run(nil, c.otherSet())
	c.more = []any{to("added.test", "direct")}
	renamed := c.otherSet(to("added.test", "direct"))
	renamed["name"] = "another"
	resolved := c.otherSet(to("added.test", "direct"))
	resolved["dns"] = c.setDNS("dns-other", "127.0.0.2")
	forwarded := c.otherSet(to("added.test", "direct"))
	forwarded["dnsOutbounds"] = map[string]any{"dns-out": map[string]any{"address": "127.0.0.1", "port": 5353}}
	strategy := c.otherSet(to("added.test", "direct"))
	strategy["routing"].(map[string]any)["domainStrategy"] = "IPIfNonMatch"
	for name, sets := range map[string][]any{
		"another name":                         {renamed},
		"another DNS":                          {resolved},
		"other settings of a DNS outbound":     {forwarded},
		"another way to resolve names":         {strategy},
		"no rule set":                          {},
		"one more rule set":                    {c.otherSet(to("added.test", "direct")), renamed},
		"something that is not a rule set too": {c.otherSet(to("added.test", "direct")), "not a rule set"},
	} {
		if err := ReloadRouting(c.config(nil, sets...)); !errors.Is(err, ErrRestartNeeded) {
			t.Errorf("a change to %s: %v, want a restart asked for", name, err)
		}
	}
	unbuilt := c.otherSet(map[string]any{"type": "field", "domain": []string{"full:lost.test"}, "balancerTag": "missing"})
	if err := ReloadRouting(c.config(nil, unbuilt)); err == nil || errors.Is(err, ErrRestartNeeded) {
		t.Errorf("a change to rules that cannot be built: %v", err)
	}
	if added := c.get("added.test"); added != "a" {
		t.Fatalf("a change that was not taken changed the tunnel's own rules: added.test went to %q", added)
	}
	if status := c.status(); !slices.Equal(status.Installed, []string{"other"}) || status.Seq != 0 {
		t.Fatalf("a change that was not taken left the core at %+v", status)
	}
	// And the change the core can take is still taken after them.
	if err := ReloadRouting(c.config(nil, c.otherSet(to("added.test", "direct")))); err != nil {
		t.Fatal(err)
	}
	if added := c.get("added.test"); added != "side" {
		t.Fatalf("after the change added.test went to %q", added)
	}
}

// A reload asks the open connections where they go now when it changes the per-app rules
// (reload_test.go), and those of a rule set are per-app rules: the connections that began under
// it are asked by them.
func TestAChangeOfThePerAppRulesOfARuleSetReroutes(t *testing.T) {
	const (
		listed = `{"ruleTag":"elarni-per-app-listed-0","inboundTag":["elarni-tun"],"process":["/opt/app"],"outboundTag":"elarni-direct"}`
		normal = `{"inboundTag":["elarni-apps-0"],"outboundTag":"elarni-direct"}`
	)
	blocked := strings.Replace(listed, `"elarni-direct"`, `"elarni-block"`, 1)
	set := func(name string, rules ...string) string {
		return `{"name":"` + name + `","routing":{"rules":[` + strings.Join(rules, ",") + `]}}`
	}
	config := func(sets ...string) string {
		return `{"routing":{"rules":[` + listed + `]},"elarniRuleSets":{"sets":[` + strings.Join(sets, ",") + `]}}`
	}
	for _, test := range []struct {
		name          string
		before, after string
		changed       bool
	}{
		{"the same rule sets", config(set("one", listed, normal), set("two", blocked)), config(set("one", listed, normal), set("two", blocked)), false},
		{"a rule of normal routing in a rule set", config(set("one", listed, normal)), config(set("one", listed)), false},
		{"an app's target in a rule set", config(set("one", listed), set("two", listed)), config(set("one", listed), set("two", blocked)), true},
		{"the rule sets' rules the other way round", config(set("one", listed), set("two", blocked)), config(set("one", blocked), set("two", listed)), true},
		{"a rule that went from one rule set to the next", config(set("one", listed, blocked), set("two")), config(set("one", listed), set("two", blocked)), true},
		{"something that is no rule set beside them", config(set("one", listed), `"none"`), config(set("one", listed), `"none"`), false},
		{"rules of a rule set that cannot be read", config(set("one", listed)), config(set("one", "1")), true},
	} {
		if got := perAppRulesChanged(test.before, test.after); got != test.changed {
			t.Errorf("%s: changed %t, want %t", test.name, got, test.changed)
		}
	}
}

// listed is a listed rule of the per-app gate (opened.go), which says what programs the tunnel
// takes. No connection of these tests comes in by its inbound.
func listed(program, outbound string) map[string]any {
	return map[string]any{"type": "field", "ruleTag": "elarni-per-app-listed-0", "inboundTag": []string{"elarni-tun"},
		"process": []string{program}, "outboundTag": outbound}
}

// What programs the tunnel takes is one answer for a core: the connections a program had before
// the tunnel are reset or left by it when the tunnel starts and when the answer changes
// (opened.go), not at a move. A rule set whose per-app rules give another answer than the
// tunnel's own is left out, and a change that gives another answer to one the core holds needs a
// restart.
func TestARuleSetTakesTheProgramsTheTunnelTakes(t *testing.T) {
	c := newSetsCore(t)
	c.more = []any{listed("/opt/app", "direct")}
	named := func(name string, more ...any) map[string]any {
		set := c.otherSet(more...)
		set["name"], set["dns"] = name, c.setDNS("dns-"+name, "127.0.0.1")
		return set
	}
	rest := map[string]any{"type": "field", "ruleTag": "elarni-per-app-other", "inboundTag": []string{"elarni-tun"}, "outboundTag": "direct"}
	sets := func(same map[string]any) []any {
		return []any{named("taken", listed("/opt/app", "block")), same, named("another", listed("/opt/other", "direct")), named("none"),
			named("rest", listed("/opt/app", "direct"), rest)}
	}
	c.run(nil, sets(named("same", listed("/opt/app", "direct"), to("added.test", "direct")))...)
	status := c.status()
	if !slices.Equal(status.Installed, []string{"same"}) || len(status.Omitted) != 4 {
		t.Fatalf("the core reports %+v, want only the rule set that takes what the tunnel takes", status)
	}
	for _, left := range status.Omitted {
		if !strings.Contains(left.Reason, "programs") {
			t.Errorf("the rule set %q was left out for %q", left.Name, left.Reason)
		}
	}
	// A change of what the tunnel takes that the rule set does not make with it.
	c.more = []any{listed("/opt/app", "block")}
	if err := ReloadRouting(c.config(nil, sets(named("same", listed("/opt/app", "direct")))...)); !errors.Is(err, ErrRestartNeeded) {
		t.Fatalf("a change that leaves a rule set with other programs than the tunnel's: %v, want a restart asked for", err)
	}
	if len(tunnelRules) != 1 || tunnelRules[0].tunnel {
		t.Fatalf("a change that was not taken changed what the tunnel takes: %+v", tunnelRules)
	}
	// And one that all of them make.
	if err := ReloadRouting(c.config(nil, sets(named("same", listed("/opt/app", "block")))...)); err != nil {
		t.Fatalf("a change of what the tunnel and its rule set take: %v", err)
	}
	if len(tunnelRules) != 1 || !tunnelRules[0].tunnel {
		t.Fatalf("after the change the tunnel takes %+v", tunnelRules)
	}
}
