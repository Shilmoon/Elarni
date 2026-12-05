package xray

import (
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
	"testing"
	"time"

	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/platform"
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
