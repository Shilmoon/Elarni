package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"golang.org/x/net/proxy"
	"google.golang.org/protobuf/proto"
)

// reloadFixture is a listener that answers every connection with its name.
func reloadFixture(t *testing.T, name string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = connection.Write([]byte(name))
			_ = connection.Close()
		}
	}()
	return listener.Addr().String()
}

// freePort picks a port below the ephemeral ranges (Linux 32768 and up, Windows and macOS 49152 and
// up), free for TCP and UDP, as the splithttp tests do: a port the system handed out and this test freed
// could go to another test process's outgoing connection before the core binds it ("bind: address
// already in use" under CI load, 2026-12-04).
func freePort(t *testing.T) int {
	t.Helper()
	for range 64 {
		port := 20000 + rand.IntN(12000)
		address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		tcp, err := net.Listen("tcp", address)
		if err != nil {
			continue
		}
		udp, err := net.ListenPacket("udp", address)
		tcp.Close()
		if err == nil {
			udp.Close()
			return port
		}
	}
	t.Fatal("no free port below the ephemeral range")
	return 0
}

// A per-app change replaces routing rules and the outbounds they name. The running core takes
// that as it is, with its listeners and its other outbounds untouched; anything more needs a
// restart and changes nothing.
func TestReloadRoutingReplacesRulesAndTheirOutbounds(t *testing.T) {
	first, second := reloadFixture(t, "first"), reloadFixture(t, "second")
	port := freePort(t)
	config := func(inboundPort int, outbounds, rules string) string {
		return fmt.Sprintf(`{"log":{"loglevel":"none"},
			"inbounds":[{"tag":"in","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"noauth"}}],
			"outbounds":[%s],"routing":{"domainStrategy":"AsIs","rules":[%s]}}`, inboundPort, outbounds, rules)
	}
	direct := `{"tag":"direct","protocol":"freedom"}`
	block := `{"tag":"block","protocol":"blackhole"}`
	// What app targets compile to: an outbound of their own, here one that always goes to the second listener.
	app := `{"tag":"elarni-app-0","protocol":"freedom","settings":{"redirect":"` + second + `"}}`
	toBlock := `{"ruleTag":"elarni-per-app-other","inboundTag":["in"],"outboundTag":"block"}`
	toApp := `{"ruleTag":"elarni-per-app-listed-0","inboundTag":["in"],"outboundTag":"elarni-app-0"}`

	if err := RunXrayFromJSON(config(port, direct+","+block, toBlock)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	read := func() string {
		t.Helper()
		dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), nil, &net.Dialer{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		connection, err := dialer.Dial("tcp", first)
		if err != nil {
			return "refused"
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
		answer, _ := io.ReadAll(connection)
		return string(answer)
	}
	if answer := read(); answer == "first" || answer == "second" {
		t.Fatalf("the blocking rule let the connection through: %q", answer)
	}

	// A connection that stays open across the reloads keeps its route.
	held, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()

	// The rule goes: the first outbound takes the connection.
	if err := ReloadRouting(config(port, direct+","+block, "")); err != nil {
		t.Fatal(err)
	}
	if answer := read(); answer != "first" {
		t.Fatalf("after the rule left: %q", answer)
	}
	// A rule with an outbound of its own comes, and an outbound nothing names leaves.
	if err := ReloadRouting(config(port, direct+","+app, toApp)); err != nil {
		t.Fatal(err)
	}
	if answer := read(); answer != "second" {
		t.Fatalf("after the app's rule came: %q", answer)
	}
	// Per-app routing as the app compiles it: its rules send the tunnel's traffic through a
	// loopback outbound back to the router, where the rest of the rules see it under that tag.
	again := `{"tag":"elarni-apps-0","protocol":"loopback","settings":{"inboundTag":"elarni-apps-0"}}`
	throughLoopback := `{"ruleTag":"elarni-per-app-other","inboundTag":["in"],"outboundTag":"elarni-apps-0"},` +
		`{"inboundTag":["elarni-apps-0"],"outboundTag":"elarni-app-0"}`
	if err := ReloadRouting(config(port, direct+","+app+","+again, throughLoopback)); err != nil {
		t.Fatal(err)
	}
	if answer := read(); answer != "second" {
		t.Fatalf("through the loopback outbound: %q", answer)
	}
	if err := ReloadRouting(config(port, direct+","+app, toApp)); err != nil {
		t.Fatal(err)
	}
	if answer := read(); answer != "second" {
		t.Fatalf("after the loopback outbound left: %q", answer)
	}
	// The listener was never closed.
	if _, err := held.Write([]byte{5, 1, 0}); err != nil {
		t.Fatalf("the reloads closed an open connection: %v", err)
	}
	reply := make([]byte, 2)
	_ = held.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(held, reply); err != nil || reply[0] != 5 {
		t.Fatalf("the reloads closed an open connection: %v %v", reply, err)
	}

	// More than rules and their outbounds: refused, and the core routes as before.
	for name, changed := range map[string]string{
		"another listener":        config(freePort(t), direct+","+app, toApp),
		"a kept outbound changed": config(port, direct+","+strings.Replace(app, second, first, 1), toApp),
		"another first outbound":  config(port, app+","+direct, toApp),
		"another strategy":        strings.Replace(config(port, direct+","+app, toApp), "AsIs", "IPIfNonMatch", 1),
		"an outbound without tag": config(port, direct+","+app+`,{"protocol":"blackhole"}`, toApp),
	} {
		if err := ReloadRouting(changed); !errors.Is(err, ErrRestartNeeded) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A rule the core cannot build fails the reload and takes back the outbound it added.
	if err := ReloadRouting(config(port, direct+","+app+","+block, `{"inboundTag":["in"],"ip":["not an address"],"outboundTag":"block"}`)); err == nil || errors.Is(err, ErrRestartNeeded) {
		t.Errorf("a broken rule: %v", err)
	}
	if answer := read(); answer != "second" {
		t.Fatalf("after refused reloads: %q", answer)
	}
	if err := ReloadRouting(config(port, direct+","+app+","+block, toApp)); err != nil {
		t.Fatalf("the failed reload left its outbound behind: %v", err)
	}

	// The per-app gate the opened-connections pass reads follows the reload.
	if len(tunnelRules) != 0 || !tunnelRest {
		t.Fatalf("gate %+v %v", tunnelRules, tunnelRest)
	}
	withProcess := strings.Replace(toApp, `"inboundTag":["in"]`, `"inboundTag":["in"],"process":["curl"]`, 1)
	if err := ReloadRouting(config(port, direct+","+app+","+block, withProcess)); err != nil {
		t.Fatal(err)
	}
	if len(tunnelRules) != 1 || tunnelRules[0].processes[0] != "curl" {
		t.Fatalf("gate after a reload: %+v", tunnelRules)
	}

	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
	if err := ReloadRouting(config(port, direct, "")); err == nil {
		t.Fatal("a stopped core took a reload")
	}
}

// The compiler names a per-app target's outbound after its settings: "elarni-app-" and 16 hex
// digits of their hash without their secrets (compiler.rs apply_per_app_routing), in the order of
// the tags. An app that loses its server, an app whose "Include programs it starts" is switched
// on, and a local proxy on another port then only add and remove outbounds, which the running
// core takes. Numbered in the targets' order, the same changes gave a kept tag other settings,
// which needs a restart.
func TestReloadRoutingTakesPerAppTargetChanges(t *testing.T) {
	port := freePort(t)
	config := func(outbounds []string, rules ...string) string {
		return fmt.Sprintf(`{"log":{"loglevel":"none"},
			"inbounds":[{"tag":"in","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"noauth"}}],
			"outbounds":[%s],"routing":{"domainStrategy":"AsIs","rules":[%s]}}`,
			port, strings.Join(append([]string{`{"tag":"elarni-direct","protocol":"freedom"}`}, outbounds...), ","),
			strings.Join(rules, ","))
	}
	server := func(tag string, serverPort int) string {
		return fmt.Sprintf(`{"tag":%q,"protocol":"vless","settings":{"address":"127.0.0.1","port":%d,`+
			`"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}}`, tag, serverPort)
	}
	proxy := func(tag string, proxyPort int) string {
		return fmt.Sprintf(`{"tag":%q,"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":%d}]}}`, tag, proxyPort)
	}
	rule := func(index int, process, tag string) string {
		return fmt.Sprintf(`{"ruleTag":"elarni-per-app-listed-%d","inboundTag":["in"],"process":[%q],"outboundTag":%q}`,
			index, process, tag)
	}
	// Two servers and a local proxy on two ports, by their names.
	const proxy1088, first, second, proxy1089 = "elarni-app-1b9c4e7a02d6f835", "elarni-app-3f6e0a2c9b7d1458",
		"elarni-app-a4d21c8e5f093b76", "elarni-app-e07f5b3d8a1c6294"
	tests := []struct {
		name           string
		before, after  string
		added, removed []string
		// The same change with the tags numbered in the targets' order.
		numberedBefore, numberedAfter string
	}{
		{
			name:    "an app loses its server",
			before:  config([]string{server(first, 1), server(second, 2)}, rule(0, "telegram", first), rule(1, "steam", second)),
			after:   config([]string{server(second, 2)}, rule(0, "steam", second)),
			removed: []string{first},
			numberedBefore: config([]string{server("elarni-app-0", 1), server("elarni-app-1", 2)},
				rule(0, "telegram", "elarni-app-0"), rule(1, "steam", "elarni-app-1")),
			numberedAfter: config([]string{server("elarni-app-0", 2)}, rule(0, "steam", "elarni-app-0")),
		},
		{
			// The rule "/opt/x" becomes "children:/opt/x", and the editor moves its target to the
			// end of the targets (per_app_routing.dart _replaceRule), after "/usr/bin/app"'s.
			name:   "an app includes the programs it starts",
			before: config([]string{server(first, 1), server(second, 2)}, rule(0, "/opt/x", first), rule(1, "/usr/bin/app", second)),
			after: config([]string{server(first, 1), server(second, 2)},
				rule(0, "/opt/x", first), rule(1, "/usr/bin/app", second), rule(2, "children:/opt/x", first)),
			numberedBefore: config([]string{server("elarni-app-0", 1), server("elarni-app-1", 2)},
				rule(0, "/opt/x", "elarni-app-0"), rule(1, "/usr/bin/app", "elarni-app-1")),
			numberedAfter: config([]string{server("elarni-app-0", 2), server("elarni-app-1", 1)},
				rule(0, "/opt/x", "elarni-app-1"), rule(1, "/usr/bin/app", "elarni-app-0"), rule(2, "children:/opt/x", "elarni-app-1")),
		},
		{
			name:    "a local proxy on another port",
			before:  config([]string{proxy(proxy1088, 1088), server(first, 1)}, rule(0, "curl", proxy1088), rule(1, "telegram", first)),
			after:   config([]string{server(first, 1), proxy(proxy1089, 1089)}, rule(0, "curl", proxy1089), rule(1, "telegram", first)),
			added:   []string{proxy1089},
			removed: []string{proxy1088},
			numberedBefore: config([]string{proxy("elarni-app-0", 1088), server("elarni-app-1", 1)},
				rule(0, "curl", "elarni-app-0"), rule(1, "telegram", "elarni-app-1")),
			numberedAfter: config([]string{proxy("elarni-app-0", 1089), server("elarni-app-1", 1)},
				rule(0, "curl", "elarni-app-0"), rule(1, "telegram", "elarni-app-1")),
		},
	}
	if err := RunXrayFromJSON(tests[0].before); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	for _, test := range tests {
		change, err := routingDiff(test.before, test.after)
		if err != nil || !slices.Equal(change.added, test.added) || !slices.Equal(change.removed, test.removed) {
			t.Errorf("%s: change %+v, %v; want added %v, removed %v", test.name, change, err, test.added, test.removed)
		}
		for _, next := range []string{test.before, test.after} {
			if err := ReloadRouting(next); err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
		}
		if err := ReloadRouting(test.numberedBefore); err != nil {
			t.Fatalf("%s, numbered: %v", test.name, err)
		}
		if err := ReloadRouting(test.numberedAfter); !errors.Is(err, ErrRestartNeeded) {
			t.Errorf("%s, numbered: %v, want a restart", test.name, err)
		}
	}
}

// What the compiler emits for a run of per-app changes (native/elarni-domain/src/router_fixtures.rs
// writes them into the share package's compiled-routing fixtures, prepared as the app prepares a
// reload): an app loses its server, an app includes the programs it starts and its target moves to
// the end, a local proxy moves to another port, and an app gets its server back. Each only adds
// and removes outbounds, as compiled and as the Windows tunnel gets it, so the running core takes
// it without a restart.
func TestReloadRoutingTakesCompiledPerAppChanges(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "share", "testdata", "compiled_routing.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixtures map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatal(err)
	}
	var steps []json.RawMessage
	for index := 0; ; index++ {
		step, ok := fixtures[fmt.Sprintf("per-app-change-%d", index)]
		if !ok {
			break
		}
		steps = append(steps, step)
	}
	changes := []struct{ added, removed int }{{0, 1}, {0, 0}, {1, 1}, {1, 0}}
	if len(steps) != len(changes)+1 {
		t.Fatalf("%d per-app steps, want %d", len(steps), len(changes)+1)
	}
	windows := func(config json.RawMessage) string {
		t.Helper()
		converted, err := share.WindowsTunnelConfig(config, "Elarni")
		if err != nil {
			t.Fatal(err)
		}
		return string(converted)
	}
	// Without the TUN and the local listeners, which a test cannot open; both sides alike.
	withoutInbounds := func(config json.RawMessage) string {
		t.Helper()
		var object map[string]json.RawMessage
		if err := json.Unmarshal(config, &object); err != nil {
			t.Fatal(err)
		}
		object["inbounds"] = json.RawMessage("[]")
		text, err := json.Marshal(object)
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}
	for index, want := range changes {
		before, after := steps[index], steps[index+1]
		for _, pair := range []struct{ name, before, after string }{
			{"compiled", string(before), string(after)},
			{"windows", windows(before), windows(after)},
		} {
			change, err := routingDiff(pair.before, pair.after)
			if err != nil || len(change.added) != want.added || len(change.removed) != want.removed {
				t.Errorf("change %d, %s: %+v, %v; want %d added and %d removed", index+1, pair.name, change, err,
					want.added, want.removed)
			}
		}
	}
	if err := RunXrayFromJSON(withoutInbounds(steps[0])); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	for index, step := range steps[1:] {
		if err := ReloadRouting(withoutInbounds(step)); err != nil {
			t.Fatalf("change %d: %v", index+1, err)
		}
	}
}

// 178.1: a reload asks the open connections where they go now only when it changes the per-app
// rules: a rule of another tag, the outbounds and how a rule is written leave them as they are.
func TestOnlyAChangeOfThePerAppRulesReroutes(t *testing.T) {
	config := func(rules ...string) string {
		return `{"outbounds":[{"tag":"elarni-direct","protocol":"freedom"}],"routing":{"rules":[` + strings.Join(rules, ",") + `]}}`
	}
	const (
		listed = `{"ruleTag":"elarni-per-app-listed-0","inboundTag":["elarni-tun"],"process":["/opt/app"],"outboundTag":"elarni-direct"}`
		other  = `{"ruleTag":"elarni-per-app-other","inboundTag":["elarni-tun"],"outboundTag":"elarni-apps-0"}`
		normal = `{"inboundTag":["elarni-apps-0"],"outboundTag":"elarni-direct"}`
	)
	for _, test := range []struct {
		name          string
		before, after string
		changed       bool
	}{
		{"the same rules", config(listed, other, normal), config(listed, other, normal), false},
		{"the same rules written another way", config(listed, other),
			config(`{"outboundTag":"elarni-direct","process":["/opt/app"],"inboundTag":["elarni-tun"],"ruleTag":"elarni-per-app-listed-0"}`, other), false},
		{"another outbound list", config(listed, other),
			`{"outbounds":[{"tag":"elarni-direct","protocol":"freedom"},{"tag":"elarni-app-0","protocol":"freedom"}],"routing":{"rules":[` + listed + "," + other + `]}}`, false},
		{"a rule of normal routing", config(listed, other, normal), config(listed, other), false},
		{"an app's target", config(listed, other), config(strings.Replace(listed, `"elarni-direct"`, `"elarni-block"`, 1), other), true},
		{"per-app routing turned on", config(normal), config(listed, other, normal), true},
		{"per-app routing turned off", config(listed, other, normal), config(normal), true},
		{"the rules' order", config(listed, other), config(other, listed), true},
		{"rules that cannot be read", config(listed, other), `{"routing":{"rules":[1]}}`, true},
	} {
		if got := perAppRulesChanged(test.before, test.after); got != test.changed {
			t.Errorf("%s: changed %t, want %t", test.name, got, test.changed)
		}
	}
}

// Concurrent WithAssetScope (e.g. profileHostMappings for another routing profile) must not race
// with ReloadRouting or StartXrayFromJSON reading the active tunnel's geodata assets.
func TestReloadRoutingAndStartCoreSerializeWithAssetScope(t *testing.T) {
	writeGeoSite := func(dir, code, domain string) {
		raw, err := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{{
			Code:   code,
			Domain: []*geodata.Domain{{Value: domain, Type: geodata.Domain_Full}},
		}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dirP1 := t.TempDir()
	dirP2 := t.TempDir()
	writeGeoSite(dirP1, "ALPHA", "alpha.example")
	writeGeoSite(dirP2, "BETA", "beta.example")

	t.Setenv(platform.AssetLocation, dirP1)

	cfg := func(extraDomain string) string {
		rules := `{"type":"field","domain":["geosite:alpha"],"outboundTag":"direct"}`
		if extraDomain != "" {
			rules += `,{"type":"field","domain":["full:` + extraDomain + `"],"outboundTag":"block"}`
		}
		return `{"log":{"loglevel":"none"},"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],"routing":{"domainStrategy":"AsIs","rules":[` + rules + `]}}`
	}
	if err := RunXrayFromJSON(cfg("")); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = StopXray() }()

	const iterations = 25
	var wg sync.WaitGroup
	errCh := make(chan error, 3)

	// Goroutine 1: repeatedly swaps process asset location to dirP2 (which lacks ALPHA) inside WithAssetScope.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range iterations {
			err := WithAssetScope(func() (func(), error) {
				prev := os.Getenv(platform.AssetLocation)
				if err := os.Setenv(platform.AssetLocation, dirP2); err != nil {
					return nil, err
				}
				return func() { _ = os.Setenv(platform.AssetLocation, prev) }, nil
			}, func() error {
				_, err := share.ProfileHostMappings(`{"dns":{"hosts":{"geosite:beta":"192.0.2.2"}}}`, []string{"beta.example"})
				return err
			})
			if err != nil {
				errCh <- fmt.Errorf("WithAssetScope failed: %w", err)
				return
			}
		}
	}()

	// Goroutine 2: repeatedly reloads routing referencing geosite:alpha from dirP1.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range iterations {
			if err := ReloadRouting(cfg(fmt.Sprintf("extra-%d.test", i))); err != nil {
				errCh <- fmt.Errorf("ReloadRouting saw swapped assets on iter %d: %w", i, err)
				return
			}
		}
	}()

	// Goroutine 3: repeatedly starts and closes a core referencing geosite:alpha from dirP1.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range iterations {
			inst, err := StartXrayFromJSON(cfg(""))
			if err != nil {
				errCh <- fmt.Errorf("StartXrayFromJSON saw swapped assets on iter %d: %w", i, err)
				return
			}
			_ = inst.Close()
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func makePolicyReloadFixture(socksPort, portA, portB int, freedomAddr string, rev uint64, extraOutbounds []any, extraRules []any) (string, []byte) {
	cfg, manifest := makePolicyFixture(socksPort, portA, portB, freedomAddr)
	cfg["elarniPolicy"] = map[string]any{"version": 1, "revision": rev, "blockTag": "elarni-policy-block"}
	manifest["revision"] = rev
	cfg["outbounds"] = append(cfg["outbounds"].([]any),
		map[string]any{"tag": "primary-fo", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": portA}},
		map[string]any{"tag": "backup-fo", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": portB}},
	)
	cfg["outbounds"] = append(cfg["outbounds"].([]any), extraOutbounds...)
	rt := cfg["routing"].(map[string]any)
	rt["balancers"] = append(rt["balancers"].([]any),
		map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:primary-fo", "elarni-exact:backup-fo"}},
	)
	rt["rules"] = append(extraRules, rt["rules"].([]any)...)
	cfgBytes, _ := json.Marshal(cfg)
	manifest["configDigest"] = policySHA256(string(cfgBytes))
	manifestBytes, _ := json.Marshal(manifest)
	return string(cfgBytes), manifestBytes
}

func TestReloadRoutingWithPolicyPerAppChangesPreserveLiveChoice(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	appExit := newPolicyHTTPExit(t, "exit-app")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)

	cfg42, manifest42 := makePolicyReloadFixture(socksPort, exitA.port, exitB.port, freedomTrap.address, 42, nil, nil)
	if err := RunXrayFromJSONWithPolicy(cfg42, manifest42); err != nil {
		t.Fatalf("RunXrayFromJSONWithPolicy failed: %v", err)
	}
	if err := StartFailover(FailoverSpec{
		Balancer: "elarni-failover",
		Members:  []string{"primary-fo", "backup-fo"},
		Targets:  []FailoverTarget{{URL: "http://probe.test/"}},
	}); err != nil {
		t.Fatalf("StartFailover failed: %v", err)
	}
	initial, err := ReadPolicyGroups()
	if err != nil {
		t.Fatalf("ReadPolicyGroups failed: %v", err)
	}

	// Switch group 0 live from initial member 0 (exit-A) to member 1 (exit-B).
	switched, err := SelectPolicyMember(PolicySelectRequest{
		Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 1,
		RequestID: "pre-reload-switch", Group: 0, Member: 1,
	})
	if err != nil || switched.Groups[0].Active == nil || *switched.Groups[0].Active != 1 {
		t.Fatalf("pre-reload switch failed: %+v err=%v", switched, err)
	}
	if got, err := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second); err != nil || got != "exit-B" {
		t.Fatalf("pre-reload selected.test = (%q, %v), want exit-B", got, err)
	}

	// Keep a raw TCP connection open on the SOCKS listener across reloads.
	held, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()

	// 1. Add a Per-App outbound and routing rule via ReloadRoutingWithPolicy (revision 42 -> 43).
	// Notice manifest43 still compiles group 0 selected=0; live selection 1 MUST be preserved.
	appOutbound := []any{
		map[string]any{"tag": "elarni-app-live", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": appExit.port}},
	}
	appRule := []any{
		map[string]any{"type": "field", "ruleTag": "elarni-per-app-listed-0", "domain": []string{"full:app.test"}, "outboundTag": "elarni-app-live"},
	}
	cfg43, manifest43 := makePolicyReloadFixture(socksPort, exitA.port, exitB.port, freedomTrap.address, 43, appOutbound, appRule)
	afterAdd, err := ReloadRoutingWithPolicy(cfg43, manifest43, initial.Session, 42)
	if err != nil {
		t.Fatalf("ReloadRoutingWithPolicy (add per-app) failed: %v", err)
	}
	if afterAdd.Session != initial.Session || afterAdd.Revision != 43 {
		t.Fatalf("unexpected session/revision after add reload: %+v", afterAdd)
	}
	if afterAdd.Groups[0].Active == nil || *afterAdd.Groups[0].Active != 1 || afterAdd.Groups[0].Generation != switched.Groups[0].Generation {
		t.Fatalf("live manual choice was lost across add reload: %+v", afterAdd.Groups[0])
	}
	if got, err := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second); err != nil || got != "exit-B" {
		t.Fatalf("selected.test after add reload = (%q, %v), want exit-B", got, err)
	}
	if got, err := policyDialThroughSOCKS(socksPort, "app.test", 3*time.Second); err != nil || got != "exit-app" {
		t.Fatalf("app.test after add reload = (%q, %v), want exit-app", got, err)
	}
	if status, running := ReadFailover(); !running || status.Active != "primary-fo" {
		t.Fatalf("failover state disturbed by policy reload: (%+v, %v)", status, running)
	}

	// 2. Remove the Per-App outbound and routing rule via ReloadRoutingWithPolicy (revision 43 -> 44).
	cfg44, manifest44 := makePolicyReloadFixture(socksPort, exitA.port, exitB.port, freedomTrap.address, 44, nil, nil)
	afterRemove, err := ReloadRoutingWithPolicy(cfg44, manifest44, initial.Session, 43)
	if err != nil {
		t.Fatalf("ReloadRoutingWithPolicy (remove per-app) failed: %v", err)
	}
	if afterRemove.Session != initial.Session || afterRemove.Revision != 44 {
		t.Fatalf("unexpected session/revision after remove reload: %+v", afterRemove)
	}
	if afterRemove.Groups[0].Active == nil || *afterRemove.Groups[0].Active != 1 {
		t.Fatalf("live manual choice was lost across remove reload: %+v", afterRemove.Groups[0])
	}
	if got, err := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second); err != nil || got != "exit-B" {
		t.Fatalf("selected.test after remove reload = (%q, %v), want exit-B", got, err)
	}
	coreServerMu.Lock()
	manager := coreServer.GetFeature(outbound.ManagerType()).(outbound.Manager)
	removedHandler := manager.GetHandler("elarni-app-live")
	coreServerMu.Unlock()
	if removedHandler != nil {
		t.Fatal("removed Per-App outbound handler still registered after reload")
	}

	// Listener stayed open throughout both reloads.
	if _, err := held.Write([]byte{5, 1, 0}); err != nil {
		t.Fatalf("reloads closed held listener connection: %v", err)
	}
	reply := make([]byte, 2)
	_ = held.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(held, reply); err != nil || reply[0] != 5 {
		t.Fatalf("held listener connection broken after reloads: %v %v", reply, err)
	}

	// 3. Config-only ReloadRouting MUST fail closed on an active policy session without mutation.
	if err := ReloadRouting(cfg44); !errors.Is(err, ErrPolicyManifestRequired) {
		t.Fatalf("legacy ReloadRouting on active policy session = %v, want ErrPolicyManifestRequired", err)
	}
	if got, err := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second); err != nil || got != "exit-B" {
		t.Fatalf("legacy ReloadRouting refusal disturbed active routing: (%q, %v)", got, err)
	}

	// 4. Config-only ReloadRouting on a legacy session MUST reject policy-marked configs.
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
	legacyCfg := `{"log":{"loglevel":"none"},"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"domainStrategy":"AsIs","rules":[]}}`
	if err := RunXrayFromJSON(legacyCfg); err != nil {
		t.Fatal(err)
	}
	if err := ReloadRouting(cfg44); !errors.Is(err, ErrPolicyManifestRequired) {
		t.Fatalf("legacy ReloadRouting with policy-marked config = %v, want ErrPolicyManifestRequired", err)
	}
}

func TestReloadRoutingWithPolicyAtomicRejectionsLeaveStateUntouched(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	exitC := newPolicyHTTPExit(t, "exit-C")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)

	cfg42, manifest42 := makePolicyReloadFixture(socksPort, exitA.port, exitB.port, freedomTrap.address, 42, nil, nil)
	if err := RunXrayFromJSONWithPolicy(cfg42, manifest42); err != nil {
		t.Fatalf("RunXrayFromJSONWithPolicy failed: %v", err)
	}
	if err := StartFailover(FailoverSpec{
		Balancer: "elarni-failover",
		Members:  []string{"primary-fo", "backup-fo"},
		Targets:  []FailoverTarget{{URL: "http://probe.test/"}},
	}); err != nil {
		t.Fatalf("StartFailover failed: %v", err)
	}
	initial, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}
	switched, err := SelectPolicyMember(PolicySelectRequest{
		Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 1,
		RequestID: "keep-b", Group: 0, Member: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	buildMutated := func(rev uint64, mutate func(cfg, m map[string]any)) (string, []byte) {
		cfg, m := makePolicyFixture(socksPort, exitA.port, exitB.port, freedomTrap.address)
		cfg["elarniPolicy"] = map[string]any{"version": 1, "revision": rev, "blockTag": "elarni-policy-block"}
		m["revision"] = rev
		cfg["outbounds"] = append(cfg["outbounds"].([]any),
			map[string]any{"tag": "primary-fo", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitA.port}},
			map[string]any{"tag": "backup-fo", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitB.port}},
		)
		rt := cfg["routing"].(map[string]any)
		rt["balancers"] = append(rt["balancers"].([]any),
			map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:primary-fo", "elarni-exact:backup-fo"}},
		)
		m["configDigest"] = "__AUTO__"
		mutate(cfg, m)
		cfgBytes, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if m["configDigest"] == "__AUTO__" {
			m["configDigest"] = policySHA256(string(cfgBytes))
		}
		mBytes, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return string(cfgBytes), mBytes
	}

	cases := []struct {
		name     string
		session  string
		expRev   uint64
		rev      uint64
		mutate   func(cfg, m map[string]any)
		wantErr  error
		wantPref string
	}{
		{
			name:    "changed retained outbound settings",
			session: initial.Session, expRev: 42, rev: 43,
			mutate: func(cfg, _ map[string]any) {
				cfg["outbounds"].([]any)[2].(map[string]any)["settings"].(map[string]any)["port"] = exitC.port
			},
			wantErr: ErrRestartNeeded,
		},
		{
			name:    "changed first outbound order",
			session: initial.Session, expRev: 42, rev: 43,
			mutate: func(cfg, _ map[string]any) {
				obs := cfg["outbounds"].([]any)
				obs[0], obs[5] = obs[5], obs[0]
			},
			wantErr: ErrRestartNeeded,
		},
		{
			name:    "added declared policy group member",
			session: initial.Session, expRev: 42, rev: 43,
			mutate: func(cfg, m map[string]any) {
				cfg["outbounds"] = append(cfg["outbounds"].([]any),
					map[string]any{"tag": "elarni-policy-client-c", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitC.port}},
				)
				g0 := m["groups"].([]any)[0].(map[string]any)
				g0["members"] = append(g0["members"].([]any), map[string]any{"slot": 2, "tag": "elarni-policy-client-c", "prepared": true})
				m["owners"] = append(m["owners"].([]any), map[string]any{"tag": "elarni-policy-client-c", "group": 0, "member": 2})
			},
			wantErr: ErrRestartNeeded,
		},
		{
			name:    "changed declared policy group strategy",
			session: initial.Session, expRev: 42, rev: 43,
			mutate: func(_, m map[string]any) {
				g0 := m["groups"].([]any)[0].(map[string]any)
				g0["strategy"] = "fallback"
				delete(g0, "selected")
			},
			wantErr: ErrRestartNeeded,
		},
		{
			name:    "removed active failover member outbound",
			session: initial.Session, expRev: 42, rev: 43,
			mutate: func(cfg, _ map[string]any) {
				obs := cfg["outbounds"].([]any)
				cfg["outbounds"] = obs[:len(obs)-1]
			},
			wantErr: ErrRestartNeeded,
		},
		{
			name:    "stale expectedRevision",
			session: initial.Session, expRev: 41, rev: 43,
			mutate:  func(_, _ map[string]any) {},
			wantErr: ErrPolicyRevisionConflict,
		},
		{
			name:    "regressed manifest revision",
			session: initial.Session, expRev: 42, rev: 41,
			mutate:  func(_, _ map[string]any) {},
			wantErr: ErrPolicyRevisionConflict,
		},
		{
			name:    "stale expectedSession",
			session: "00000000deadbeef", expRev: 42, rev: 43,
			mutate:  func(_, _ map[string]any) {},
			wantErr: ErrPolicySessionChanged,
		},
		{
			name:    "mismatched configDigest",
			session: initial.Session, expRev: 42, rev: 43,
			mutate: func(_, m map[string]any) {
				m["configDigest"] = strings.Repeat("0", 64)
			},
			wantErr: ErrPolicyInvalid,
		},
		{
			name:    "broken routing rule rolls back added outbound",
			session: initial.Session, expRev: 42, rev: 43,
			mutate: func(cfg, _ map[string]any) {
				cfg["outbounds"] = append(cfg["outbounds"].([]any),
					map[string]any{"tag": "elarni-app-rollback", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitC.port}},
				)
				rt := cfg["routing"].(map[string]any)
				rt["rules"] = append(rt["rules"].([]any),
					map[string]any{"type": "field", "domain": []string{"regexp:[unclosed"}, "outboundTag": "elarni-app-rollback"},
				)
			},
			wantPref: "xray_reload_failed:",
		},
	}

	assertUntouched := func(t *testing.T, label string) {
		t.Helper()
		if sess := ActivePolicySession(); sess == nil || sess.SessionID() != initial.Session || sess.manifest.Revision != 42 {
			t.Fatalf("%s mutated ActivePolicySession: %+v", label, sess)
		}
		snap, err := ReadPolicyGroups()
		if err != nil {
			t.Fatalf("%s broke ReadPolicyGroups: %v", label, err)
		}
		if snap.Revision != 42 || snap.PolicySequence != switched.PolicySequence ||
			snap.Groups[0].Active == nil || *snap.Groups[0].Active != 1 || snap.Groups[0].Generation != switched.Groups[0].Generation {
			t.Fatalf("%s mutated group state: got %+v, want %+v", label, snap, switched)
		}
		coreServerMu.Lock()
		manager := coreServer.GetFeature(outbound.ManagerType()).(outbound.Manager)
		leaked := manager.GetHandler("elarni-app-rollback")
		coreServerMu.Unlock()
		if leaked != nil {
			t.Fatalf("%s leaked added outbound handler elarni-app-rollback", label)
		}
		if got, err := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second); err != nil || got != "exit-B" {
			t.Fatalf("%s disturbed live routing: (%q, %v)", label, got, err)
		}
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgRaw, mRaw := buildMutated(tc.rev, tc.mutate)
			_, err := ReloadRoutingWithPolicy(cfgRaw, mRaw, tc.session, tc.expRev)
			if err == nil {
				t.Fatalf("%s unexpectedly succeeded", tc.name)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s err = %v, want errors.Is(..., %v)", tc.name, err, tc.wantErr)
			}
			if tc.wantPref != "" && !strings.HasPrefix(err.Error(), tc.wantPref) {
				t.Fatalf("%s err = %v, want prefix %q", tc.name, err, tc.wantPref)
			}
			assertUntouched(t, tc.name)
		})
	}

	// Prove rolled-back outbound tag was cleanly removed and can now be added by a valid reload.
	okCfg, okManifest := makePolicyReloadFixture(socksPort, exitA.port, exitB.port, freedomTrap.address, 43,
		[]any{map[string]any{"tag": "elarni-app-rollback", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitC.port}}},
		[]any{map[string]any{"type": "field", "domain": []string{"full:ok.test"}, "outboundTag": "elarni-app-rollback"}},
	)
	if _, err := ReloadRoutingWithPolicy(okCfg, okManifest, initial.Session, 42); err != nil {
		t.Fatalf("valid reload after rollback failed: %v", err)
	}

	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
	if _, err := ReloadRoutingWithPolicy(okCfg, okManifest, initial.Session, 43); !errors.Is(err, ErrPolicySessionChanged) {
		t.Fatalf("ReloadRoutingWithPolicy after StopXray = %v, want ErrPolicySessionChanged", err)
	}
}

func TestReloadRoutingWithPolicyValidatesRequiredRuleSets(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	appExit := newPolicyHTTPExit(t, "exit-app")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)

	build := func(rev uint64, extraOutbounds, extraPrimaryRules, setRules []any) (string, []byte) {
		cfg, m := makePolicyFixture(socksPort, exitA.port, exitB.port, freedomTrap.address)
		cfg["dns"] = map[string]any{"servers": []string{"192.0.2.53"}}
		cfg["elarniPolicy"] = map[string]any{"version": 1, "revision": rev, "blockTag": "elarni-policy-block"}
		m["revision"] = rev
		m["requiredRuleSets"] = []string{"req-backup"}
		cfg["outbounds"] = append(cfg["outbounds"].([]any),
			map[string]any{"tag": "backup-1", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitB.port}},
		)
		cfg["outbounds"] = append(cfg["outbounds"].([]any), extraOutbounds...)
		rt := cfg["routing"].(map[string]any)
		rt["rules"] = append(extraPrimaryRules, rt["rules"].([]any)...)
		if setRules == nil {
			setRules = rt["rules"].([]any)
		}
		cfg["elarniRuleSets"] = map[string]any{
			"sets": []any{map[string]any{
				"name":    "req-backup",
				"members": []string{"backup-1"},
				"routing": map[string]any{
					"domainStrategy": "AsIs",
					"balancers":      rt["balancers"],
					"rules":          setRules,
				},
			}},
		}
		cfgBytes, _ := json.Marshal(cfg)
		m["configDigest"] = policySHA256(string(cfgBytes))
		mBytes, _ := json.Marshal(m)
		return string(cfgBytes), mBytes
	}

	cfg1, m1 := build(1, nil, nil, nil)
	if err := RunXrayFromJSONWithPolicy(cfg1, m1); err != nil {
		t.Fatalf("RunXrayFromJSONWithPolicy with requiredRuleSets failed: %v", err)
	}
	initial, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SelectPolicyMember(PolicySelectRequest{
		Session: initial.Session, Revision: 1, ExpectedGroupGeneration: 1,
		RequestID: "rs-to-b", Group: 0, Member: 1,
	}); err != nil {
		t.Fatal(err)
	}

	// Reload that omits protected policy rules in required rule set must fail closed without mutation.
	badCfg, badM := build(2, nil, nil, []any{
		map[string]any{"type": "field", "domain": []string{"full:other.test"}, "outboundTag": "first-freedom"},
	})
	if _, err := ReloadRoutingWithPolicy(badCfg, badM, initial.Session, 1); !errors.Is(err, ErrPolicyInvalid) {
		t.Fatalf("reload omitting protected rule in requiredRuleSets = %v, want ErrPolicyInvalid", err)
	}

	// Valid reload updating both primary and required rule set succeeds and preserves live choice 1.
	appOut := []any{map[string]any{"tag": "elarni-app-rs", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": appExit.port}}}
	appRule := []any{map[string]any{"type": "field", "ruleTag": "elarni-per-app-listed-0", "domain": []string{"full:apprs.test"}, "outboundTag": "elarni-app-rs"}}
	okCfg, okM := build(2, appOut, appRule, nil)
	reloaded, err := ReloadRoutingWithPolicy(okCfg, okM, initial.Session, 1)
	if err != nil {
		t.Fatalf("valid reload with requiredRuleSets failed: %v", err)
	}
	if reloaded.Revision != 2 || reloaded.Groups[0].Active == nil || *reloaded.Groups[0].Active != 1 {
		t.Fatalf("unexpected state after requiredRuleSets reload: %+v", reloaded)
	}
	if got, err := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second); err != nil || got != "exit-B" {
		t.Fatalf("selected.test = (%q, %v), want exit-B", got, err)
	}
	if got, err := policyDialThroughSOCKS(socksPort, "apprs.test", 3*time.Second); err != nil || got != "exit-app" {
		t.Fatalf("apprs.test = (%q, %v), want exit-app", got, err)
	}
}

// Finding 1 regression: changed configs/manifests cannot reuse the installed revision, exact
// retries at the same revision return the live snapshot idempotently without republishing, and
// revision advancement invalidates pre-reload requestId replays.
func TestReloadRoutingWithPolicyRevisionMonotonicityAndIdempotentRetry(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	policyTold := &atomic.Int32{}
	SetPolicyListener(func() { policyTold.Add(1) })
	t.Cleanup(func() { SetPolicyListener(nil) })

	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	appExit := newPolicyHTTPExit(t, "exit-app")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)

	cfg42, manifest42 := makePolicyReloadFixture(socksPort, exitA.port, exitB.port, freedomTrap.address, 42, nil, nil)
	if err := RunXrayFromJSONWithPolicy(cfg42, manifest42); err != nil {
		t.Fatalf("RunXrayFromJSONWithPolicy failed: %v", err)
	}
	initial, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}
	req42 := PolicySelectRequest{
		Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 1,
		RequestID: "rev42-to-b", Group: 0, Member: 1,
	}
	switched, err := SelectPolicyMember(req42)
	if err != nil {
		t.Fatalf("SelectPolicyMember failed: %v", err)
	}
	waitTold(t, "after initial select", policyTold, 1)

	coreServerMu.Lock()
	routes := coreServer.GetFeature(routing.RouterType()).(*router.Router)
	beforeRouteGen := routes.RouteGeneration()
	coreServerMu.Unlock()
	beforeTold := policyTold.Load()

	// 1. Equal revision (42) with a changed config/outbound must fail with ErrPolicyRevisionConflict.
	cfg42Mut, manifest42Mut := makePolicyReloadFixture(socksPort, exitA.port, exitB.port, freedomTrap.address, 42,
		[]any{map[string]any{"tag": "elarni-app-same-rev", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": appExit.port}}},
		[]any{map[string]any{"type": "field", "domain": []string{"full:samerev.test"}, "outboundTag": "elarni-app-same-rev"}},
	)
	if _, err := ReloadRoutingWithPolicy(cfg42Mut, manifest42Mut, initial.Session, 42); !errors.Is(err, ErrPolicyRevisionConflict) {
		t.Fatalf("equal-revision changed config = %v, want ErrPolicyRevisionConflict", err)
	}

	// 2. Equal revision (42) with identical config but mutated manifest field must also fail.
	var mObj map[string]any
	if err := json.Unmarshal(manifest42, &mObj); err != nil {
		t.Fatal(err)
	}
	mObj["groups"].([]any)[0].(map[string]any)["selected"] = 1
	mMutBytes, _ := json.Marshal(mObj)
	if _, err := ReloadRoutingWithPolicy(cfg42, mMutBytes, initial.Session, 42); !errors.Is(err, ErrPolicyRevisionConflict) {
		t.Fatalf("equal-revision mutated manifest = %v, want ErrPolicyRevisionConflict", err)
	}

	// 3. Exact retry of identical installed config+manifest at revision 42 returns current live
	// snapshot idempotently without republishing or bumping counters.
	retried, err := ReloadRoutingWithPolicy(cfg42, manifest42, initial.Session, 42)
	if err != nil {
		t.Fatalf("exact idempotent reload retry failed: %v", err)
	}
	if retried.Revision != 42 || retried.PolicySequence != switched.PolicySequence ||
		retried.Groups[0].Active == nil || *retried.Groups[0].Active != 1 || retried.Groups[0].Generation != switched.Groups[0].Generation {
		t.Fatalf("idempotent retry altered snapshot: got %+v, want %+v", retried, switched)
	}
	if routes.RouteGeneration() != beforeRouteGen {
		t.Fatalf("idempotent retry bumped routeGeneration: %d -> %d", beforeRouteGen, routes.RouteGeneration())
	}
	time.Sleep(25 * time.Millisecond)
	if policyTold.Load() != beforeTold {
		t.Fatalf("idempotent retry spuriously fired policyListener: %d -> %d", beforeTold, policyTold.Load())
	}

	// 4. Publishing the changed config at strictly newer revision 43 succeeds and invalidates
	// pre-reload requestId replays from revision 42.
	cfg43, manifest43 := makePolicyReloadFixture(socksPort, exitA.port, exitB.port, freedomTrap.address, 43,
		[]any{map[string]any{"tag": "elarni-app-same-rev", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": appExit.port}}},
		[]any{map[string]any{"type": "field", "domain": []string{"full:samerev.test"}, "outboundTag": "elarni-app-same-rev"}},
	)
	if _, err := ReloadRoutingWithPolicy(cfg43, manifest43, initial.Session, 42); err != nil {
		t.Fatalf("strictly newer revision 43 reload failed: %v", err)
	}
	if _, err := SelectPolicyMember(req42); !errors.Is(err, ErrPolicyRevisionConflict) {
		t.Fatalf("pre-reload requestId replay after rev 43 = %v, want ErrPolicyRevisionConflict", err)
	}
	req43ReusedID := req42
	req43ReusedID.Revision = 43
	if _, err := SelectPolicyMember(req43ReusedID); !errors.Is(err, ErrPolicyInvalid) {
		t.Fatalf("reused requestId with new revision 43 = %v, want ErrPolicyInvalid", err)
	}
}

// Finding 2 regression: live reload refuses to stage any added outbound whose tag matches an
// existing non-policy balancer selector (primary or installed rule set) before commit.
func TestReloadRoutingRejectsStagedOutboundMatchingNonPolicyBalancerSelector(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	appExit := newPolicyHTTPExit(t, "exit-app")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)

	build := func(rev uint64, primaryBal, setBal []any, extraOut, extraRules []any) (string, []byte) {
		cfg, m := makePolicyFixture(socksPort, exitA.port, exitB.port, freedomTrap.address)
		cfg["dns"] = map[string]any{"servers": []string{"192.0.2.53"}}
		cfg["elarniPolicy"] = map[string]any{"version": 1, "revision": rev, "blockTag": "elarni-policy-block"}
		m["revision"] = rev
		m["requiredRuleSets"] = []string{"req-backup"}
		cfg["outbounds"] = append(cfg["outbounds"].([]any),
			map[string]any{"tag": "backup-1", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitB.port}},
			map[string]any{"tag": "elarni-app-seed", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitA.port}},
		)
		cfg["outbounds"] = append(cfg["outbounds"].([]any), extraOut...)
		rt := cfg["routing"].(map[string]any)
		baseBals := append([]any{}, rt["balancers"].([]any)...)
		rt["balancers"] = append(append([]any{}, baseBals...), primaryBal...)
		rt["rules"] = append(extraRules, rt["rules"].([]any)...)
		cfg["elarniRuleSets"] = map[string]any{
			"sets": []any{map[string]any{
				"name":    "req-backup",
				"members": []string{"backup-1"},
				"routing": map[string]any{
					"domainStrategy": "AsIs",
					"balancers":      append(append([]any{}, baseBals...), setBal...),
					"rules":          rt["rules"],
				},
			}},
		}
		cfgBytes, _ := json.Marshal(cfg)
		m["configDigest"] = policySHA256(string(cfgBytes))
		mBytes, _ := json.Marshal(m)
		return string(cfgBytes), mBytes
	}

	primaryPrefixBal := []any{map[string]any{"tag": "custom-prefix-primary", "selector": []string{"elarni-app-"}}}
	setPrefixBal := []any{map[string]any{"tag": "custom-prefix-set", "selector": []string{"elarni-setapp-"}}}

	cfg1, m1 := build(1, primaryPrefixBal, setPrefixBal, nil, nil)
	if err := RunXrayFromJSONWithPolicy(cfg1, m1); err != nil {
		t.Fatalf("RunXrayFromJSONWithPolicy failed: %v", err)
	}
	initial, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Adding an outbound matching primary non-policy prefix selector "elarni-app-" -> ErrRestartNeeded.
	matchPrimaryOut := []any{map[string]any{"tag": "elarni-app-staged", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": appExit.port}}}
	matchPrimaryRule := []any{map[string]any{"type": "field", "domain": []string{"full:staged.test"}, "outboundTag": "elarni-app-staged"}}
	cfgPrimary, mPrimary := build(2, primaryPrefixBal, setPrefixBal, matchPrimaryOut, matchPrimaryRule)
	if _, err := ReloadRoutingWithPolicy(cfgPrimary, mPrimary, initial.Session, 1); !errors.Is(err, ErrRestartNeeded) {
		t.Fatalf("staged outbound matching primary prefix balancer = %v, want ErrRestartNeeded", err)
	}

	// 2. Adding an outbound matching installed rule set's non-policy prefix selector "elarni-setapp-" -> ErrRestartNeeded.
	matchSetOut := []any{map[string]any{"tag": "elarni-setapp-staged", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": appExit.port}}}
	matchSetRule := []any{map[string]any{"type": "field", "domain": []string{"full:stagedset.test"}, "outboundTag": "elarni-setapp-staged"}}
	cfgSet, mSet := build(2, primaryPrefixBal, setPrefixBal, matchSetOut, matchSetRule)
	if _, err := ReloadRoutingWithPolicy(cfgSet, mSet, initial.Session, 1); !errors.Is(err, ErrRestartNeeded) {
		t.Fatalf("staged outbound matching rule-set prefix balancer = %v, want ErrRestartNeeded", err)
	}

	coreServerMu.Lock()
	manager := coreServer.GetFeature(outbound.ManagerType()).(outbound.Manager)
	h1, h2 := manager.GetHandler("elarni-app-staged"), manager.GetHandler("elarni-setapp-staged")
	coreServerMu.Unlock()
	if h1 != nil || h2 != nil {
		t.Fatalf("rejected staged handlers leaked into outbound.Manager: %v %v", h1, h2)
	}

	// 3. Adding a disjoint tag not matched by either non-policy selector succeeds cleanly.
	safeOut := []any{map[string]any{"tag": "elarni-safe-extra", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": appExit.port}}}
	safeRule := []any{map[string]any{"type": "field", "domain": []string{"full:safe.test"}, "outboundTag": "elarni-safe-extra"}}
	cfgSafe, mSafe := build(2, primaryPrefixBal, setPrefixBal, safeOut, safeRule)
	if _, err := ReloadRoutingWithPolicy(cfgSafe, mSafe, initial.Session, 1); err != nil {
		t.Fatalf("disjoint staged outbound reload failed: %v", err)
	}
	if got, err := policyDialThroughSOCKS(socksPort, "safe.test", 3*time.Second); err != nil || got != "exit-app" {
		t.Fatalf("safe.test = (%q, %v), want exit-app", got, err)
	}
}

type sentinelDynamicOutbound struct {
	tag    string
	closed atomic.Bool
}

func (s *sentinelDynamicOutbound) Tag() string                               { return s.tag }
func (s *sentinelDynamicOutbound) Dispatch(context.Context, *transport.Link) {}
func (s *sentinelDynamicOutbound) SenderSettings() *serial.TypedMessage      { return nil }
func (s *sentinelDynamicOutbound) ProxySettings() *serial.TypedMessage       { return nil }
func (s *sentinelDynamicOutbound) Start() error                              { return nil }
func (s *sentinelDynamicOutbound) Close() error                              { s.closed.Store(true); return nil }

// Finding 3 regression: staging rollback must never remove or close a handler already registered
// in outbound.Manager before the reload began (e.g., dynamically added handlers absent from JSON).
func TestReloadRoutingRollbackPreservesPreExistingDynamicHandler(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	appExit := newPolicyHTTPExit(t, "exit-app")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)

	cfg42, manifest42 := makePolicyReloadFixture(socksPort, exitA.port, exitB.port, freedomTrap.address, 42, nil, nil)
	if err := RunXrayFromJSONWithPolicy(cfg42, manifest42); err != nil {
		t.Fatalf("RunXrayFromJSONWithPolicy failed: %v", err)
	}
	initial, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}

	dyn := &sentinelDynamicOutbound{tag: "elarni-dynamic-live"}
	coreServerMu.Lock()
	manager := coreServer.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if err := manager.AddHandler(context.Background(), dyn); err != nil {
		coreServerMu.Unlock()
		t.Fatalf("AddHandler dynamic sentinel failed: %v", err)
	}
	coreServerMu.Unlock()

	// Reload adds BOTH a brand-new tag ("elarni-app-before-collision") and the already-registered
	// dynamic tag ("elarni-dynamic-live"). Staging must fail cleanly without touching dyn or leaking
	// the brand-new tag.
	cfg43, manifest43 := makePolicyReloadFixture(socksPort, exitA.port, exitB.port, freedomTrap.address, 43,
		[]any{
			map[string]any{"tag": "elarni-app-before-collision", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": appExit.port}},
			map[string]any{"tag": "elarni-dynamic-live", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": appExit.port}},
		},
		[]any{map[string]any{"type": "field", "domain": []string{"full:dyn.test"}, "outboundTag": "elarni-dynamic-live"}},
	)
	if _, err := ReloadRoutingWithPolicy(cfg43, manifest43, initial.Session, 42); err == nil || !strings.HasPrefix(err.Error(), "xray_reload_failed:") {
		t.Fatalf("colliding reload = %v, want xray_reload_failed:", err)
	}

	coreServerMu.Lock()
	kept := manager.GetHandler("elarni-dynamic-live")
	leaked := manager.GetHandler("elarni-app-before-collision")
	coreServerMu.Unlock()
	if kept != dyn {
		t.Fatalf("pre-existing dynamic handler was removed or replaced: got %#v, want %#v", kept, dyn)
	}
	if dyn.closed.Load() {
		t.Fatal("pre-existing dynamic handler was closed during rollback")
	}
	if leaked != nil {
		t.Fatal("staged outbound elarni-app-before-collision leaked after collision refusal")
	}
	if got, err := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second); err != nil || got != "exit-A" {
		t.Fatalf("active routing broken after colliding reload: (%q, %v)", got, err)
	}
}

// Finding 4 regression: transient prepared=false unavailability of a manually selected member
// blocks the group without discarding the intended choice; restoring prepared=true in a later
// compatible reload automatically restores that choice unless superseded by a newer SelectPolicyMember.
func TestReloadRoutingWithPolicyPreservesManualChoiceAcrossTransientUnavailability(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	exitC := newPolicyHTTPExit(t, "exit-C")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)

	build := func(rev uint64, bPrepared bool) (string, []byte) {
		outbounds := []any{
			map[string]any{"tag": "first-freedom", "protocol": "freedom", "settings": map[string]any{"redirect": freedomTrap.address}},
			map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
			map[string]any{"tag": "elarni-policy-client-a", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitA.port}},
			map[string]any{"tag": "elarni-policy-client-c", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitC.port}},
		}
		if bPrepared {
			outbounds = append(outbounds, map[string]any{"tag": "elarni-policy-client-b", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitB.port}})
		}
		cfg := map[string]any{
			"log":          map[string]any{"loglevel": "none"},
			"elarniPolicy": map[string]any{"version": 1, "revision": rev, "blockTag": "elarni-policy-block"},
			"inbounds": []any{
				map[string]any{"tag": "in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}},
			},
			"outbounds": outbounds,
			"routing": map[string]any{
				"domainStrategy": "AsIs",
				"balancers": []any{
					map[string]any{"tag": "elarni-policy-manual", "selector": []string{"elarni-exact:elarni-policy-block"}},
				},
				"rules": []any{
					map[string]any{"type": "field", "ruleTag": "r-manual", "domain": []string{"full:selected.test"}, "balancerTag": "elarni-policy-manual"},
				},
			},
		}
		owners := []any{
			map[string]any{"tag": "elarni-policy-client-a", "group": 0, "member": 0},
			map[string]any{"tag": "elarni-policy-client-c", "group": 0, "member": 2},
		}
		if bPrepared {
			owners = append(owners, map[string]any{"tag": "elarni-policy-client-b", "group": 0, "member": 1})
		}
		cfgBytes, _ := json.Marshal(cfg)
		manifest := map[string]any{
			"version":              1,
			"revision":             rev,
			"configDigest":         policySHA256(string(cfgBytes)),
			"blockTag":             "elarni-policy-block",
			"requiresDefaultProxy": true,
			"groups": []any{
				map[string]any{
					"slot": 0, "balancer": "elarni-policy-manual", "strategy": "select", "selected": 0,
					"members": []any{
						map[string]any{"slot": 0, "tag": "elarni-policy-client-a", "prepared": true},
						map[string]any{"slot": 1, "tag": "elarni-policy-client-b", "prepared": bPrepared},
						map[string]any{"slot": 2, "tag": "elarni-policy-client-c", "prepared": true},
					},
				},
			},
			"rules":  []any{map[string]any{"slot": 0, "tags": []string{"r-manual"}, "group": 0}},
			"owners": owners,
		}
		mBytes, _ := json.Marshal(manifest)
		return string(cfgBytes), mBytes
	}

	// Start with A active, then manually select B (slot 1).
	cfg1, m1 := build(1, true)
	if err := RunXrayFromJSONWithPolicy(cfg1, m1); err != nil {
		t.Fatal(err)
	}
	initial, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}
	selB, err := SelectPolicyMember(PolicySelectRequest{
		Session: initial.Session, Revision: 1, ExpectedGroupGeneration: 1,
		RequestID: "choose-b", Group: 0, Member: 1,
	})
	if err != nil || selB.Groups[0].Active == nil || *selB.Groups[0].Active != 1 {
		t.Fatalf("select B failed: %+v err=%v", selB, err)
	}
	if got, err := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second); err != nil || got != "exit-B" {
		t.Fatalf("selected.test = (%q, %v), want exit-B", got, err)
	}

	// Compatible reload rev 2: B becomes transiently unprepared -> group blocks (no fallback to A!).
	cfg2, m2 := build(2, false)
	blockedSnap, err := ReloadRoutingWithPolicy(cfg2, m2, initial.Session, 1)
	if err != nil {
		t.Fatalf("reload rev 2 (B unprepared) failed: %v", err)
	}
	if blockedSnap.Groups[0].State != PolicyGroupStateBlocked || blockedSnap.Groups[0].Active != nil || blockedSnap.Groups[0].Reason != "member_unavailable" {
		t.Fatalf("expected group 0 blocked with member_unavailable, got %+v", blockedSnap.Groups[0])
	}
	if body, dialErr := policyDialThroughSOCKS(socksPort, "selected.test", 2*time.Second); dialErr == nil {
		t.Fatalf("selected.test leaked to %q while B was unprepared", body)
	}

	// Compatible reload rev 3: B returns prepared -> group automatically restores B as active!
	cfg3, m3 := build(3, true)
	restoredSnap, err := ReloadRoutingWithPolicy(cfg3, m3, initial.Session, 2)
	if err != nil {
		t.Fatalf("reload rev 3 (B restored) failed: %v", err)
	}
	if restoredSnap.Groups[0].State != PolicyGroupStateReady || restoredSnap.Groups[0].Active == nil || *restoredSnap.Groups[0].Active != 1 {
		t.Fatalf("expected group 0 to restore B (slot 1), got %+v", restoredSnap.Groups[0])
	}
	if restoredSnap.Groups[0].Generation <= blockedSnap.Groups[0].Generation {
		t.Fatalf("restoring B did not advance groupGeneration: %d -> %d", blockedSnap.Groups[0].Generation, restoredSnap.Groups[0].Generation)
	}
	coreServerMu.Lock()
	routes := coreServer.GetFeature(routing.RouterType()).(*router.Router)
	coreServerMu.Unlock()
	if routes.RecoverySequence() != 0 {
		t.Fatalf("policy restoration unexpectedly advanced recoverySequence to %d", routes.RecoverySequence())
	}
	if got, err := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second); err != nil || got != "exit-B" {
		t.Fatalf("selected.test after B restored = (%q, %v), want exit-B", got, err)
	}

	// Superseding selection: B goes unprepared again (rev 4), user switches to C (slot 2), then B
	// returns prepared (rev 5) -> group MUST stay on C.
	cfg4, m4 := build(4, false)
	blockedAgain, err := ReloadRoutingWithPolicy(cfg4, m4, initial.Session, 3)
	if err != nil {
		t.Fatalf("reload rev 4 failed: %v", err)
	}
	selC, err := SelectPolicyMember(PolicySelectRequest{
		Session: initial.Session, Revision: 4, ExpectedGroupGeneration: blockedAgain.Groups[0].Generation,
		RequestID: "supersede-c", Group: 0, Member: 2,
	})
	if err != nil || selC.Groups[0].Active == nil || *selC.Groups[0].Active != 2 {
		t.Fatalf("superseding select C failed: %+v err=%v", selC, err)
	}
	cfg5, m5 := build(5, true)
	keptC, err := ReloadRoutingWithPolicy(cfg5, m5, initial.Session, 4)
	if err != nil {
		t.Fatalf("reload rev 5 failed: %v", err)
	}
	if keptC.Groups[0].State != PolicyGroupStateReady || keptC.Groups[0].Active == nil || *keptC.Groups[0].Active != 2 {
		t.Fatalf("superseding choice C was overwritten when B returned: %+v", keptC.Groups[0])
	}
	if got, err := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second); err != nil || got != "exit-C" {
		t.Fatalf("selected.test after B returned with C selected = (%q, %v), want exit-C", got, err)
	}
}

func makePolicyReserveFixture(
	socksPort, portA, portB int,
	freedomAddr string,
	rev uint64,
	failoverOutbounds []any,
	extraOutbounds []any,
	extraRules []any,
) (string, []byte) {
	cfg, manifest := makePolicyFixture(socksPort, portA, portB, freedomAddr)
	cfg["elarniPolicy"] = map[string]any{"version": 1, "revision": rev, "blockTag": "elarni-policy-block"}
	manifest["revision"] = rev
	cfg["outbounds"] = append(cfg["outbounds"].([]any), failoverOutbounds...)
	cfg["outbounds"] = append(cfg["outbounds"].([]any), extraOutbounds...)
	rt := cfg["routing"].(map[string]any)
	rt["balancers"] = append(rt["balancers"].([]any),
		map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:primary-fo"}},
	)
	rt["rules"] = append(extraRules, rt["rules"].([]any)...)
	cfgBytes, _ := json.Marshal(cfg)
	manifest["configDigest"] = policySHA256(string(cfgBytes))
	manifestBytes, _ := json.Marshal(manifest)
	return string(cfgBytes), manifestBytes
}

func TestRestoreFailoverSyncsPolicyConfigDigest(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	trusted, pool := reserveCertificate(t)
	prevRoots := failoverRoots
	failoverRoots = pool
	t.Cleanup(func() { failoverRoots = prevRoots })

	primarySrv := newFailoverServer(t, "primary-fo")
	backupSrv := newFailoverServer(t, "backup-fo")
	primarySrv.tls = trusted
	backupSrv.tls = trusted
	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)

	initialFO := []any{
		map[string]any{"tag": "primary-fo", "protocol": "freedom", "settings": map[string]any{"redirect": primarySrv.address}},
		map[string]any{"tag": "backup-fo", "protocol": "blackhole", "settings": map[string]any{}},
	}
	cfg1, manifest1 := makePolicyReserveFixture(socksPort, exitA.port, exitB.port, freedomTrap.address, 1, initialFO, nil, nil)
	if err := RunXrayFromJSONWithPolicy(cfg1, manifest1); err != nil {
		t.Fatalf("RunXrayFromJSONWithPolicy failed: %v", err)
	}
	spec := FailoverSpec{
		Balancer:  "elarni-failover",
		Members:   []string{"primary-fo", "backup-fo"},
		Reserve:   []string{"backup-fo"},
		Missing:   []string{"backup-fo"},
		Targets:   []FailoverTarget{{URL: "https://probe.test/204", ExpectedStatus: 204}},
		Transfers: []FailoverTarget{{URL: "https://probe.test/big"}},
	}
	if err := startFailover(spec, reserveTimings()); err != nil {
		t.Fatalf("startFailover failed: %v", err)
	}
	if !FailoverStartWorks() {
		t.Fatal("FailoverStartWorks returned false")
	}
	status := waitFailover(t, "missing reserve token", func(s FailoverStatus) bool {
		return s.RestoreToken != "" && memberStates(s)["backup-fo"] == "missing"
	})
	initial, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}

	openBackup := map[string]any{"tag": "backup-fo", "protocol": "freedom", "settings": map[string]any{"redirect": backupSrv.address}}
	openBackupRaw, _ := json.Marshal(openBackup)
	if err := RestoreFailover(status.RestoreToken, []json.RawMessage{openBackupRaw}); err != nil {
		t.Fatalf("RestoreFailover failed: %v", err)
	}

	coreServerMu.Lock()
	afterRunning := runningConfig
	coreServerMu.Unlock()
	wantDigest := policySHA256(afterRunning)
	if got := ActivePolicySession().manifest.ConfigDigest; got != wantDigest {
		t.Fatalf("corePolicy.manifest.ConfigDigest = %q, want %q", got, wantDigest)
	}

	// Idempotent ReloadRoutingWithPolicy with the post-restore config and rebound manifest succeeds.
	var rebound map[string]any
	if err := json.Unmarshal(manifest1, &rebound); err != nil {
		t.Fatal(err)
	}
	rebound["configDigest"] = wantDigest
	reboundRaw, _ := json.Marshal(rebound)
	snap, err := ReloadRoutingWithPolicy(afterRunning, reboundRaw, initial.Session, 1)
	if err != nil {
		t.Fatalf("idempotent ReloadRoutingWithPolicy after RestoreFailover failed: %v", err)
	}
	if snap.Revision != 1 || snap.Session != initial.Session {
		t.Fatalf("unexpected idempotent snapshot: %+v", snap)
	}

	// Stale pre-restore config at equal revision must still fail with ErrPolicyRevisionConflict.
	if _, err := ReloadRoutingWithPolicy(cfg1, manifest1, initial.Session, 1); !errors.Is(err, ErrPolicyRevisionConflict) {
		t.Fatalf("stale pre-restore equal-revision reload = %v, want ErrPolicyRevisionConflict", err)
	}
}

func TestReloadRoutingWithPolicyRestoringEqualAndNewerRevision(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	trusted, pool := reserveCertificate(t)
	prevRoots := failoverRoots
	failoverRoots = pool
	t.Cleanup(func() { failoverRoots = prevRoots })

	primarySrv := newFailoverServer(t, "primary-fo")
	backup1Srv := newFailoverServer(t, "backup1-fo")
	backup2Srv := newFailoverServer(t, "backup2-fo")
	primarySrv.tls = trusted
	backup1Srv.tls = trusted
	backup2Srv.tls = trusted
	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	appExit := newPolicyHTTPExit(t, "exit-app")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)

	closed1 := map[string]any{"tag": "backup1-fo", "protocol": "blackhole", "settings": map[string]any{}}
	closed2 := map[string]any{"tag": "backup2-fo", "protocol": "blackhole", "settings": map[string]any{}}
	open1 := map[string]any{"tag": "backup1-fo", "protocol": "freedom", "settings": map[string]any{"redirect": backup1Srv.address}}
	open2 := map[string]any{"tag": "backup2-fo", "protocol": "freedom", "settings": map[string]any{"redirect": backup2Srv.address}}
	prim := map[string]any{"tag": "primary-fo", "protocol": "freedom", "settings": map[string]any{"redirect": primarySrv.address}}

	cfg42, manifest42 := makePolicyReserveFixture(socksPort, exitA.port, exitB.port, freedomTrap.address, 42, []any{prim, closed1, closed2}, nil, nil)
	if err := RunXrayFromJSONWithPolicy(cfg42, manifest42); err != nil {
		t.Fatalf("RunXrayFromJSONWithPolicy failed: %v", err)
	}
	spec := FailoverSpec{
		Balancer:  "elarni-failover",
		Members:   []string{"primary-fo", "backup1-fo", "backup2-fo"},
		Reserve:   []string{"backup1-fo", "backup2-fo"},
		Missing:   []string{"backup1-fo", "backup2-fo"},
		Targets:   []FailoverTarget{{URL: "https://probe.test/204", ExpectedStatus: 204}},
		Transfers: []FailoverTarget{{URL: "https://probe.test/big"}},
	}
	if err := startFailover(spec, reserveTimings()); err != nil {
		t.Fatalf("startFailover failed: %v", err)
	}
	if !FailoverStartWorks() {
		t.Fatal("FailoverStartWorks returned false")
	}
	status := waitFailover(t, "missing reserve servers", func(s FailoverStatus) bool {
		states := memberStates(s)
		return s.RestoreToken != "" && states["backup1-fo"] == "missing" && states["backup2-fo"] == "missing"
	})
	initial, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SelectPolicyMember(PolicySelectRequest{
		Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 1,
		RequestID: "choose-b-reserve", Group: 0, Member: 1,
	}); err != nil {
		t.Fatalf("SelectPolicyMember failed: %v", err)
	}

	// Build equal-revision config that purely reopens backup1-fo.
	cfg42Reopen, manifest42Reopen := makePolicyReserveFixture(socksPort, exitA.port, exitB.port, freedomTrap.address, 42, []any{prim, open1, closed2}, nil, nil)

	// 1. Empty restoreToken at equal revision is rejected with ErrPolicyRevisionConflict.
	if _, err := ReloadRoutingWithPolicyRestoring(cfg42Reopen, manifest42Reopen, initial.Session, 42, ""); !errors.Is(err, ErrPolicyRevisionConflict) {
		t.Fatalf("empty restoreToken at equal revision = %v, want ErrPolicyRevisionConflict", err)
	}
	// 2. Stale/invalid restoreToken at equal revision is rejected with ErrRestoreStale.
	if _, err := ReloadRoutingWithPolicyRestoring(cfg42Reopen, manifest42Reopen, initial.Session, 42, "stale-token"); !errors.Is(err, ErrRestoreStale) {
		t.Fatalf("stale restoreToken at equal revision = %v, want ErrRestoreStale", err)
	}
	// 3. Non-reopen rule/outbound change at equal revision is rejected even with valid restoreToken.
	cfg42Mutated, manifest42Mutated := makePolicyReserveFixture(
		socksPort, exitA.port, exitB.port, freedomTrap.address, 42,
		[]any{prim, open1, closed2},
		[]any{map[string]any{"tag": "elarni-app-live", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": appExit.port}}},
		[]any{map[string]any{"type": "field", "ruleTag": "elarni-per-app-listed-0", "domain": []string{"full:app.test"}, "outboundTag": "elarni-app-live"}},
	)
	if _, err := ReloadRoutingWithPolicyRestoring(cfg42Mutated, manifest42Mutated, initial.Session, 42, status.RestoreToken); !errors.Is(err, ErrPolicyRevisionConflict) {
		t.Fatalf("non-reopen change at equal revision = %v, want ErrPolicyRevisionConflict", err)
	}

	// 4. Pure reopen of backup1-fo at equal revision with valid restoreToken succeeds in place.
	snap42, err := ReloadRoutingWithPolicyRestoring(cfg42Reopen, manifest42Reopen, initial.Session, 42, status.RestoreToken)
	if err != nil {
		t.Fatalf("equal-revision pure reopen failed: %v", err)
	}
	if snap42.Revision != 42 || snap42.Groups[0].Active == nil || *snap42.Groups[0].Active != 1 {
		t.Fatalf("equal-revision reopen disturbed policy state: %+v", snap42)
	}
	if got := ActivePolicySession().manifest.ConfigDigest; got != policySHA256(cfg42Reopen) {
		t.Fatalf("ConfigDigest after equal-revision reopen = %q, want %q", got, policySHA256(cfg42Reopen))
	}
	status2 := waitFailover(t, "backup1-fo restored", func(s FailoverStatus) bool {
		states := memberStates(s)
		return states["backup1-fo"] != "missing" && states["backup2-fo"] == "missing" && s.RestoreToken != ""
	})

	// Idempotent retry at revision 42 now matches the updated digest.
	if _, err := ReloadRoutingWithPolicy(cfg42Reopen, manifest42Reopen, initial.Session, 42); err != nil {
		t.Fatalf("idempotent reload after equal-revision reopen failed: %v", err)
	}

	// 5. Strictly newer revision (42 -> 43) reopening backup2-fo alongside a new per-app rule.
	cfg43, manifest43 := makePolicyReserveFixture(
		socksPort, exitA.port, exitB.port, freedomTrap.address, 43,
		[]any{prim, open1, open2},
		[]any{map[string]any{"tag": "elarni-app-live", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": appExit.port}}},
		[]any{map[string]any{"type": "field", "ruleTag": "elarni-per-app-listed-0", "domain": []string{"full:app.test"}, "outboundTag": "elarni-app-live"}},
	)
	if _, err := ReloadRoutingWithPolicyRestoring(cfg43, manifest43, initial.Session, 42, ""); !errors.Is(err, ErrRestartNeeded) {
		t.Fatalf("newer revision reopen without token = %v, want ErrRestartNeeded", err)
	}
	if _, err := ReloadRoutingWithPolicyRestoring(cfg43, manifest43, initial.Session, 42, "stale-token"); !errors.Is(err, ErrRestoreStale) {
		t.Fatalf("newer revision reopen with stale token = %v, want ErrRestoreStale", err)
	}
	snap43, err := ReloadRoutingWithPolicyRestoring(cfg43, manifest43, initial.Session, 42, status2.RestoreToken)
	if err != nil {
		t.Fatalf("newer revision reopen with valid token failed: %v", err)
	}
	if snap43.Revision != 43 || snap43.Groups[0].Active == nil || *snap43.Groups[0].Active != 1 {
		t.Fatalf("newer revision reopen disturbed policy state: %+v", snap43)
	}
	waitFailover(t, "backup2-fo restored", func(s FailoverStatus) bool {
		return memberStates(s)["backup2-fo"] != "missing" && s.RestoreToken == ""
	})
	if got, err := policyDialThroughSOCKS(socksPort, "app.test", 3*time.Second); err != nil || got != "exit-app" {
		t.Fatalf("app.test after rev 43 reopen reload = (%q, %v), want exit-app", got, err)
	}
	if got, err := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second); err != nil || got != "exit-B" {
		t.Fatalf("selected.test after rev 43 reopen reload = (%q, %v), want exit-B", got, err)
	}
}
