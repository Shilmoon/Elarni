package xray

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/app/router"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
)

// compiledRuleSets is what the compiler emits for servers that stand behind the selected one
// under rules of their own (native/elarni-domain/src/router_fixtures.rs writes it into the share
// package's compiled-routing fixtures, each config prepared as the app prepares a start).
type compiledRuleSets struct {
	// The tunnel with its rule sets.
	Combined json.RawMessage `json:"combined"`
	Failover struct {
		Balancer string `json:"balancer"`
		// The selected server first.
		Members []struct {
			Tag string `json:"tag"`
			Set string `json:"set"`
		} `json:"members"`
	} `json:"failover"`
	// The tunnel each member's own start compiles, in the members' order.
	Alone []json.RawMessage `json:"alone"`
	// What the router is asked about; every DNS of the fixture has every name in its hosts, so
	// no question leaves this host.
	Names     []string `json:"names"`
	Addresses []string `json:"addresses"`
}

type compiledQuestion struct {
	inbound string
	target  xnet.Destination
}

// compiledConfig is a config as the tests start it: without the TUN and the local listeners,
// which a test cannot open. Routes are picked without them.
type compiledConfig struct {
	object map[string]any
	// The tags of the inbounds it had.
	inbounds []string
}

func readCompiledConfig(t *testing.T, raw []byte) compiledConfig {
	t.Helper()
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatal(err)
	}
	var inbounds []string
	for _, inbound := range object["inbounds"].([]any) {
		inbounds = append(inbounds, inbound.(map[string]any)["tag"].(string))
	}
	object["inbounds"] = []any{}
	return compiledConfig{object: object, inbounds: inbounds}
}

func (c compiledConfig) json(t *testing.T) string {
	t.Helper()
	text, err := json.Marshal(c.object)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// entries are the tags traffic enters the rules with: the inbounds', and those the config's own
// outbounds send it back in with (what a routing profile sends to the server re-enters the
// provider's rules, and so do the DNS's own queries).
func (c compiledConfig) entries() []string {
	entries := slices.Clone(c.inbounds)
	for _, item := range c.object["outbounds"].([]any) {
		outbound := item.(map[string]any)
		settings, _ := outbound["settings"].(map[string]any)
		if tag, _ := settings["inboundTag"].(string); outbound["protocol"] == "loopback" && tag != "" && !slices.Contains(entries, tag) {
			entries = append(entries, tag)
		}
	}
	return entries
}

// sets are the rule sets the config has, by their names, and the names in their order.
func (c compiledConfig) sets() (map[string]map[string]any, []string) {
	sets, names := map[string]map[string]any{}, []string{}
	section, _ := c.object["elarniRuleSets"].(map[string]any)
	list, _ := section["sets"].([]any)
	for _, item := range list {
		set := item.(map[string]any)
		name := set["name"].(string)
		sets[name], names = set, append(names, name)
	}
	return sets, names
}

// outbound is what the outbound tag is, whatever it is called: without its tag, with the
// outbound it dials through in place of that one's name, and with the settings the rule set in
// use gives a DNS outbound.
func (c compiledConfig) outbound(t *testing.T, tag string, set map[string]any, depth int) map[string]any {
	t.Helper()
	if depth > 8 {
		t.Fatalf("outbound %s dials through itself", tag)
	}
	for _, item := range c.object["outbounds"].([]any) {
		if item.(map[string]any)["tag"] != tag {
			continue
		}
		raw, err := json.Marshal(item)
		if err != nil {
			t.Fatal(err)
		}
		var content map[string]any
		if err := json.Unmarshal(raw, &content); err != nil {
			t.Fatal(err)
		}
		delete(content, "tag")
		its, _ := set["dnsOutbounds"].(map[string]any)
		if settings, has := its[tag]; has {
			content["settings"] = settings
		}
		stream, _ := content["streamSettings"].(map[string]any)
		sockopt, _ := stream["sockopt"].(map[string]any)
		if dialer, _ := sockopt["dialerProxy"].(string); dialer != "" {
			sockopt["dialerProxy"] = c.outbound(t, dialer, set, depth+1)
		}
		return content
	}
	t.Fatalf("no outbound %s", tag)
	return nil
}

func pickCompiled(t *testing.T, routes routing.Router, question compiledQuestion) string {
	t.Helper()
	route, err := routes.PickRoute(&routingsession.Context{
		Inbound:  &session.Inbound{Tag: question.inbound},
		Outbound: &session.Outbound{Target: question.target},
		Content:  &session.Content{},
	})
	if err != nil {
		t.Fatalf("%s %s: %v", question.inbound, question.target, err)
	}
	return route.GetOutboundTag()
}

// The running core holds every rule set the compiler emitted, and on each server it routes
// every question as that server's own tunnel does: to an outbound of the same content. A
// question its own tunnel sends to its server goes to that server.
func TestCompiledRuleSetsRouteAsEachServersOwnTunnel(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "share", "testdata", "compiled_routing.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixtures struct {
		RuleSets compiledRuleSets `json:"rule-sets"`
	}
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatal(err)
	}
	fixture := fixtures.RuleSets
	members := fixture.Failover.Members
	if len(members) < 2 || len(fixture.Alone) != len(members) {
		t.Fatalf("%d members, %d tunnels of their own", len(members), len(fixture.Alone))
	}
	for _, prepared := range []struct {
		name    string
		prepare func([]byte) []byte
	}{
		{"compiled", func(config []byte) []byte { return config }},
		// As the Windows and Linux helpers start it: past the elevation boundary, which answers
		// the TUN's DNS with an outbound of its own.
		{"windows", func(config []byte) []byte {
			converted, err := share.WindowsTunnelConfig(config, "Elarni", nil)
			if err != nil {
				t.Fatal(err)
			}
			return converted
		}},
	} {
		t.Run(prepared.name, func(t *testing.T) {
			combined := readCompiledConfig(t, prepared.prepare(fixture.Combined))
			sets, names := combined.sets()
			var questions []compiledQuestion
			for _, inbound := range combined.entries() {
				for _, name := range fixture.Names {
					questions = append(questions, compiledQuestion{inbound, xnet.TCPDestination(xnet.DomainAddress(name), 443)})
				}
				for _, address := range fixture.Addresses {
					questions = append(questions,
						compiledQuestion{inbound, xnet.TCPDestination(xnet.ParseAddress(address), 443)},
						compiledQuestion{inbound, xnet.UDPDestination(xnet.ParseAddress(address), 53)})
				}
			}

			if err := RunXrayFromJSON(combined.json(t)); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = StopXray() }()
			status, running := ReadRuleSets()
			if !running || len(status.Omitted) != 0 || !slices.Equal(status.Installed, names) || len(names) == 0 {
				t.Fatalf("the core holds %v and left out %v of the rule sets %v", status.Installed, status.Omitted, names)
			}
			routes := runningCore().(*core.Instance).GetFeature(routing.RouterType()).(*router.Router)
			// The tag each question gets on each server, and what that outbound is.
			tags := make([][]string, len(members))
			answers := make([][]map[string]any, len(members))
			ask := func(member int) ([]string, []map[string]any) {
				var picked []string
				var contents []map[string]any
				for _, question := range questions {
					tag := pickCompiled(t, routes, question)
					picked = append(picked, tag)
					contents = append(contents, combined.outbound(t, tag, sets[members[member].Set], 0))
				}
				return picked, contents
			}
			// On the selected server first, as the core started; then a move to each of the others.
			tags[0], answers[0] = ask(0)
			for member := 1; member < len(members); member++ {
				if members[member].Set != "" && sets[members[member].Set] == nil {
					t.Fatalf("the server %s has the rule set %s, and there is none", members[member].Tag, members[member].Set)
				}
				if _, err := routes.Select(fixture.Failover.Balancer, members[member].Tag, members[member].Set); err != nil {
					t.Fatal(err)
				}
				tags[member], answers[member] = ask(member)
			}
			// And back.
			if _, err := routes.Select(fixture.Failover.Balancer, members[0].Tag, ""); err != nil {
				t.Fatal(err)
			}
			if again, _ := ask(0); !slices.Equal(again, tags[0]) {
				t.Errorf("back on the selected server: %v, before the moves %v", again, tags[0])
			}

			differ := 0
			for member := range members {
				alone := readCompiledConfig(t, prepared.prepare(fixture.Alone[member]))
				if !slices.Equal(alone.inbounds, combined.inbounds) {
					t.Fatalf("its own tunnel has the inbounds %v, the tunnel %v", alone.inbounds, combined.inbounds)
				}
				server, err := StartXrayFromJSON(alone.json(t))
				if err != nil {
					t.Fatal(err)
				}
				own := server.GetFeature(routing.RouterType()).(routing.Router)
				first := alone.object["outbounds"].([]any)[0].(map[string]any)["tag"].(string)
				toServer, elsewhere := 0, 0
				for index, question := range questions {
					tag := pickCompiled(t, own, question)
					want := alone.outbound(t, tag, nil, 0)
					if !reflect.DeepEqual(answers[member][index], want) {
						got, _ := json.Marshal(answers[member][index])
						wanted, _ := json.Marshal(want)
						t.Errorf("server %d (%s), %s %s: the tunnel sends it to %s\n%s\nits own tunnel to %s\n%s",
							member, members[member].Tag, question.inbound, question.target, tags[member][index], got, tag, wanted)
					}
					if tag == first {
						toServer++
						if tags[member][index] != members[member].Tag {
							t.Errorf("server %d, %s %s: goes to %s, not to the server %s",
								member, question.inbound, question.target, tags[member][index], members[member].Tag)
						}
					} else {
						elsewhere++
					}
					if member != 0 && (tags[member][index] == members[member].Tag) != (tags[0][index] == members[0].Tag) {
						differ++
					}
				}
				_ = server.Close()
				// The questions tell a server's rules from another's only when they get both answers.
				if toServer == 0 || elsewhere == 0 {
					t.Errorf("server %d: %d questions go to the server and %d elsewhere", member, toServer, elsewhere)
				}
			}
			if differ == 0 {
				t.Error("no question is routed otherwise on a backup than on the selected server")
			}
		})
	}
}
