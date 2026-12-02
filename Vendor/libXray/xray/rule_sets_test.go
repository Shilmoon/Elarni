package xray

import (
	"context"
	"encoding/json"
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

func (c *setsCore) otherSet() map[string]any {
	return map[string]any{"name": "other", "routing": setRouting("moved.test", "b"), "dns": c.setDNS("dns-other", "127.0.0.1")}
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
		},
		"routing": setRouting("direct.test", "a"),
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
	c.run(nil, unbuilt, c.otherSet(), unrouted, c.otherSet(), map[string]any{"name": "", "routing": setRouting("moved.test", "b")},
		misnamed, late, map[string]any{"name": "unruled", "dns": c.setDNS("dns-unruled", "127.0.0.1")}, "not a rule set")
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
	if !slices.Equal(omitted, []string{"unbuilt", "late", "other", "", "misnamed", "unruled", ""}) {
		t.Fatalf("the core left out %q", omitted)
	}
	for _, tag := range []string{"dns-unbuilt", "dns-unrouted", "dns-misnamed", "dns-unruled"} {
		if c.dns().IsOwnLink(session.ContextWithInbound(context.Background(), &session.Inbound{Tag: tag})) {
			t.Errorf("the DNS %q of a rule set that was left out is still the core's", tag)
		}
	}
	for _, tag := range []string{"dns-other", "dns-late"} {
		if !c.dns().IsOwnLink(session.ContextWithInbound(context.Background(), &session.Inbound{Tag: tag})) {
			t.Errorf("the DNS %q of an installed rule set is not the core's", tag)
		}
	}
	if _, err := c.router().Select("elarni-failover", "b", "misnamed"); err == nil {
		t.Error("the router holds a rule set that was left out")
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

func (c *setsCore) startSelector(members []string, sets map[string]string) error {
	return startFailover(FailoverSpec{Balancer: "elarni-failover", Members: members, Sets: sets,
		Targets: []FailoverTarget{{URL: "http://probe.test/"}}}, testFailoverTimings())
}

// The selector moves to a backup under that backup's own rules and DNS, and back. It checks the
// backup while the selected server is in use by a connection that goes as the backup's traffic
// will: under the rules in use here its server would not be found.
func TestFailoverMovesToABackupUnderItsOwnRulesAndDNS(t *testing.T) {
	c := newSetsCore(t)
	c.run(nil, c.otherSet())
	if err := c.startSelector([]string{"a", "b"}, map[string]string{"b": "other"}); err != nil {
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
	if err := c.startSelector([]string{"a", "b"}, map[string]string{"b": "other"}); err != nil {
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
	if err := c.startSelector([]string{"a", "b"}, map[string]string{"b": "other"}); err != nil {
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
	c.run(map[string]any{"balancer": "elarni-failover", "member": "b", "set": "other"}, c.otherSet())
	if err := c.startSelector([]string{"a", "direct", "b"}, nil); err != nil {
		t.Fatal(err)
	}
	if status, _ := ReadFailover(); status.Active != "a" {
		t.Fatalf("the selector began with %+v", status)
	}
	if status := c.status(); status.Set != "" || status.Member != "a" {
		t.Fatalf("the core reports %+v, the selector began with the first server under the tunnel's own rules", status)
	}
}

// A server whose rule set the core lacks is none the selector can move to: it is left out, and
// a selector with no server to move to is refused.
func TestFailoverLeavesOutAServerWhoseRuleSetTheCoreLacks(t *testing.T) {
	c := newSetsCore(t)
	c.run(nil, c.otherSet())
	if err := c.startSelector([]string{"a", "b"}, map[string]string{"b": "missing"}); err == nil || err.Error() != "failover_invalid" {
		t.Fatalf("a selector whose only backup has no rule set here: %v", err)
	}
	if err := c.startSelector([]string{"a", "b", "direct"}, map[string]string{"b": "missing"}); err != nil {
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
	// A rule set for a server the selector does not have is a mistake of whoever wrote it.
	if err := c.startSelector([]string{"a", "b"}, map[string]string{"b": "other", "c": "other"}); err == nil || err.Error() != "failover_invalid" {
		t.Fatalf("a selector with a rule set for a server it does not have: %v", err)
	}
	// The first server is the one in use: without its rule set there is nothing to start from.
	if err := c.startSelector([]string{"a", "b"}, map[string]string{"a": "missing", "b": "other"}); err == nil {
		t.Fatal("a selector started on a server whose rule set the core lacks")
	}
}
