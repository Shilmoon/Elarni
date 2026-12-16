package xray

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/xtls/xray-core/app/router"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
)

// A provider's reserve group prepared by elarni-domain while the names of its anchor and its other
// primary have no address (native/elarni-domain/src/router_fixtures.rs): the real core loads it,
// the selector takes its members, and a move sends the balancer's traffic to the reserve.
func TestPreparedReserveGroupWithoutItsAnchorLoadsAndMovesToTheReserve(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "share", "testdata", "compiled_routing.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixtures struct {
		Reserve struct {
			Config   json.RawMessage `json:"config"`
			Failover struct {
				Balancer string `json:"balancer"`
				Members  []struct {
					Tag string `json:"tag"`
					Set string `json:"set"`
				} `json:"members"`
			} `json:"failover"`
		} `json:"reserve-missing-anchor"`
	}
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatal(err)
	}
	fixture := fixtures.Reserve
	members := fixture.Failover.Members
	if len(members) != 3 {
		t.Fatalf("members %+v", members)
	}
	config := readCompiledConfig(t, fixture.Config)
	protocol := func(tag string) string {
		for _, item := range config.object["outbounds"].([]any) {
			if outbound := item.(map[string]any); outbound["tag"] == tag {
				return outbound["protocol"].(string)
			}
		}
		return ""
	}
	// The anchor and the other primary are closed; the reserve dials its address.
	if protocol(members[0].Tag) != "blackhole" || protocol(members[1].Tag) != "blackhole" || protocol(members[2].Tag) != "vless" {
		t.Fatalf("members are %s, %s, %s", protocol(members[0].Tag), protocol(members[1].Tag), protocol(members[2].Tag))
	}
	if err := RunXrayFromJSON(config.json(t)); err != nil {
		t.Fatalf("the core refused the prepared group: %v", err)
	}
	defer func() { _ = StopXray() }()
	routes := runningCore().(*core.Instance).GetFeature(routing.RouterType()).(*router.Router)
	picked := func() []string {
		var tags []string
		for _, inbound := range config.entries() {
			tags = append(tags, pickCompiled(t, routes, compiledQuestion{inbound, xnet.TCPDestination(xnet.DomainAddress("example.com"), 443)}))
		}
		return tags
	}
	if tags := picked(); !slices.Contains(tags, members[0].Tag) || slices.Contains(tags, members[2].Tag) {
		t.Fatalf("at the start the balancer's traffic went to %v", tags)
	}

	tags := make([]string, len(members))
	for i, member := range members {
		tags[i] = member.Tag
	}
	if err := startFailover(FailoverSpec{Balancer: fixture.Failover.Balancer, Members: tags,
		Targets: []FailoverTarget{{URL: "http://probe.test/"}}}, testFailoverTimings()); err != nil {
		t.Fatalf("the selector refused the group: %v", err)
	}
	status, running := ReadFailover()
	StopFailover()
	if !running || len(status.Members) != len(members) {
		t.Fatalf("the selector runs %v with %+v", running, status.Members)
	}

	if _, err := routes.Select(fixture.Failover.Balancer, members[2].Tag, members[2].Set); err != nil {
		t.Fatal(err)
	}
	if tags := picked(); !slices.Contains(tags, members[2].Tag) || slices.Contains(tags, members[0].Tag) {
		t.Fatalf("on the reserve the balancer's traffic went to %v", tags)
	}
}
