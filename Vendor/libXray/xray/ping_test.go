package xray

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/libxray/nodep"
	"github.com/xtls/xray-core/core"
)

// checkTarget is a loopback page that answers with its name ("/big" with 4 KB) and counts its
// requests. With release, an answer waits for one value from it.
type checkTarget struct {
	address  string
	requests atomic.Int32
	arrived  chan struct{}
}

func newCheckTarget(t *testing.T, name string, release chan struct{}) *checkTarget {
	t.Helper()
	target := &checkTarget{arrived: make(chan struct{}, 16)}
	// A test that ends while an answer waits, a failed one too, ends the wait before the server
	// closes: Close waits for every answer.
	quit := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target.requests.Add(1)
		select {
		case target.arrived <- struct{}{}:
		default:
		}
		if release != nil {
			select {
			case <-release:
			case <-quit:
				return
			}
		}
		if r.URL.Path == "/big" {
			fmt.Fprint(w, strings.Repeat("x", 4096))
			return
		}
		fmt.Fprint(w, name)
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(quit) })
	target.address = server.Listener.Addr().String()
	return target
}

func expectBody(body string) *nodep.ExpectedResponse {
	return &nodep.ExpectedResponse{Status: http.StatusOK, Body: body}
}

// waitLocking waits until a goroutine waits, in function itself, for a lock another holds; function
// is the start of its name in a stack trace, after the package path. False when none did.
func waitLocking(function string) bool {
	stacks := make([]byte, 1<<20)
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		for _, stack := range strings.Split(string(stacks[:runtime.Stack(stacks, true)]), "\n\n") {
			lines := strings.Split(stack, "\n")
			for i := 1; i+2 < len(lines); i++ {
				if strings.Contains(lines[0], "[sync.Mutex.Lock") && strings.HasPrefix(lines[i], "sync.(*Mutex).Lock(") &&
					strings.HasPrefix(lines[i+2], "github.com/xtls/libxray/xray."+function) {
					return true
				}
			}
		}
	}
	return false
}

func errorText(err error) string {
	if err == nil {
		return "no error"
	}
	return err.Error()
}

// startUnadmitted starts a core as startCore does, past the client policy: that still refuses the
// XDNS mask (share/client_policy.go), so no entry point starts these configurations yet.
func startUnadmitted(t *testing.T, configJSON string) (*core.Instance, *ruleSets) {
	t.Helper()
	var (
		server *core.Instance
		sets   *ruleSets
	)
	if err := WithAssetScope(nil, func() error {
		config, err := core.LoadConfig("json", strings.NewReader(configJSON))
		if err != nil {
			return err
		}
		section, err := readRuleSets(configJSON)
		if err != nil {
			return err
		}
		if server, err = core.New(config); err == nil {
			sets = installRuleSets(server, configJSON, section)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	return server, sets
}

// runUnadmitted makes such a core the running one, as RunXrayFromJSON does.
func runUnadmitted(t *testing.T, configJSON string) {
	t.Helper()
	coreLifecycleMu.Lock()
	defer coreLifecycleMu.Unlock()
	if err := runCore(configJSON, func() (*core.Instance, *ruleSets, *PolicySession, error) {
		server, sets := startUnadmitted(t, configJSON)
		return server, sets, nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
}

// The XDNS fixture follows share/xdns_traffic_test.go: VLESS with verified TLS over mKCP, carried
// in TXT questions under xdnsTestDomain. The httptest leaf certifies example.com.
const (
	xdnsTestID     = "00000000-0000-4000-8000-000000000001"
	xdnsTestDomain = "t.example.com"
)

type object = map[string]any

func xdnsTestMask(resolvers ...string) object {
	settings := object{"domains": []any{object{"names": []string{xdnsTestDomain}, "types": []int{16}, "edns0": 1232}}}
	if len(resolvers) > 0 {
		settings["resolvers"], settings["extraPoll"] = []any{object{"addrs": resolvers}}, 0
	}
	return object{"udp": []any{object{"type": "xdns", "settings": settings}}}
}

// xdnsTestServer starts the XDNS authority and VLESS server on a loopback UDP port, and a SOCKS
// listener beside it for an ordinary server. What comes through XDNS leaves to viaXDNS, whatever
// its target, and what comes through SOCKS to viaOther.
func xdnsTestServer(t *testing.T, viaXDNS, viaOther *checkTarget) (certificate []string, authority, socks int) {
	t.Helper()
	certificate, key := xdnsTestLeaf(t)
	authority, socks = freePort(t), freePort(t)
	exit := func(tag string, target *checkTarget) object {
		return object{"tag": tag, "protocol": "freedom", "settings": object{"redirect": target.address,
			"finalRules": []any{object{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}}
	}
	server, _ := startUnadmitted(t, marshal(t, object{"log": object{"loglevel": "none"},
		"inbounds": []any{
			object{"listen": "127.0.0.1", "port": authority, "protocol": "vless",
				"settings": object{"clients": []any{object{"id": xdnsTestID}}, "decryption": "none"},
				"streamSettings": object{"network": "kcp", "kcpSettings": object{"mtu": 800, "tti": 200}, "security": "tls",
					"tlsSettings": object{"certificates": []any{object{"certificate": certificate, "key": key}}},
					"finalmask":   xdnsTestMask()}},
			object{"tag": "socks", "listen": "127.0.0.1", "port": socks, "protocol": "socks", "settings": object{"auth": "noauth"}}},
		"outbounds": []any{exit("xdns", viaXDNS), exit("other", viaOther)},
		"routing":   object{"rules": []any{object{"type": "field", "inboundTag": []string{"socks"}, "outboundTag": "other"}}}}))
	t.Cleanup(func() { _ = server.Close() })
	return certificate, authority, socks
}

// xdnsTestLeaf is the httptest leaf and its key, as PEM lines.
func xdnsTestLeaf(t *testing.T) (certificate, key []string) {
	t.Helper()
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	leaf := fixture.TLS.Certificates[0]
	fixture.Close()
	der, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	lines := func(kind string, der []byte) []string {
		return strings.Split(string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})), "\n")
	}
	return lines("CERTIFICATE", leaf.Certificate[0]), lines("PRIVATE KEY", der)
}

func marshal(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// xdnsTestClient is a client configuration whose own rules send everything direct. Its outbound
// "xdns" asks resolver, "other" is an ordinary server behind the SOCKS port, and a balancer
// holds both for a selector.
func xdnsTestClient(t *testing.T, certificate []string, resolver string, socks int) string {
	t.Helper()
	return marshal(t, object{"log": object{"loglevel": "none"},
		"outbounds": []any{
			object{"tag": "direct", "protocol": "freedom"},
			object{"tag": "xdns", "protocol": "vless",
				"settings": object{"vnext": []any{object{"address": "127.0.0.1", "port": 53,
					"users": []any{object{"id": xdnsTestID, "encryption": "none"}}}}},
				"streamSettings": object{"network": "kcp", "kcpSettings": object{"mtu": 1350, "tti": 200}, "security": "tls",
					"tlsSettings": object{"serverName": "example.com", "disableSystemRoot": true,
						"certificates": []any{object{"usage": "verify", "certificate": certificate}}},
					"finalmask": xdnsTestMask("udp://" + resolver)}},
			object{"tag": "other", "protocol": "socks", "settings": object{"servers": []any{object{"address": "127.0.0.1", "port": socks}}}}},
		"routing": object{"rules": []any{object{"type": "field", "network": "tcp,udp", "outboundTag": "direct"}},
			"balancers": []any{object{"tag": "elarni-failover", "selector": []string{"elarni-exact:xdns"}}}}})
}

// A check of a core with an XDNS outbound that names no outbound would follow the routing rules,
// and an answer that came direct would pass for the tunnel. It is refused before any dial; one
// that names the XDNS outbound goes through it or fails, and the selector knows the member.
func TestXDNSCoreCheckNamesItsOutboundAndNeverGoesDirect(t *testing.T) {
	direct := newCheckTarget(t, "direct", nil)
	// A resolver that takes the questions and never answers.
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	certificate, _ := xdnsTestLeaf(t)
	runUnadmitted(t, xdnsTestClient(t, certificate, silent.LocalAddr().String(), 1))
	page := "http://" + direct.address + "/"

	if delay, _, err := PingRunningCore(context.Background(), "", 2, page, "GET", 0, expectBody("direct")); errorText(err) != "outbound_tag_required" || delay != nodep.PingDelayError {
		t.Errorf("a check that names no outbound: %s, delay %d", errorText(err), delay)
	}
	if _, _, err := PingRunningCore(context.Background(), "", 2, page, "GET", 1, expectBody("direct")); errorText(err) != "outbound_tag_required" {
		t.Errorf("a sampled check that names no outbound: %s", errorText(err))
	}
	limits := nodep.TransferLimits{Total: time.Second, Idle: time.Second, Pass: 1024}
	if result, err := TransferRunningCore(context.Background(), "", page+"big", limits); errorText(err) != "outbound_tag_required" || result.Verdict != nodep.TransferInconclusive {
		t.Errorf("a transfer check that names no outbound: %s, verdict %q", errorText(err), result.Verdict)
	}
	if _, _, err := PingRunningCore(context.Background(), "xdns", 1, page, "GET", 0, expectBody("direct")); err == nil || err.Error() == "stale_core" {
		t.Errorf("a check through an XDNS outbound whose resolver is silent: %s", errorText(err))
	}
	if n := direct.requests.Load(); n != 0 {
		t.Errorf("%d requests of these checks arrived direct", n)
	}

	// The selector only starts: nothing it would probe for is due.
	timings := testFailoverTimings()
	timings.stall = time.Hour
	if err := startFailover(FailoverSpec{Balancer: "elarni-failover", Members: []string{"xdns", "other"},
		Targets: []FailoverTarget{{URL: page}}}, timings); err != nil {
		t.Fatal(err)
	}
	coreServerMu.Lock()
	members := coreFailover.members
	coreServerMu.Unlock()
	if len(members) != 2 || !members[0].xdns || members[1].xdns {
		t.Errorf("the selector does not know its XDNS member: %+v", members)
	}
}

// A server restored to a running reserve policy is checked as the server it now is: a check that
// names it goes through it rather than being refused as a closed outbound's.
func TestRestoredServerIsCheckedAsTheServerItIs(t *testing.T) {
	const config = `{"outbounds":[{"tag":"a","protocol":"freedom"},{"tag":"b","protocol":"blackhole","settings":{}},` +
		`{"tag":"r","protocol":"freedom"}],` +
		`"routing":{"balancers":[{"tag":"elarni-failover","selector":["elarni-exact:a"]}],` +
		`"rules":[{"type":"field","network":"tcp,udp","balancerTag":"elarni-failover"}]}}`
	if err := RunXrayFromJSON(config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	// Nothing the selector would do on its own is due.
	timings := reserveTimings()
	timings.stall, timings.returns = time.Hour, []time.Duration{time.Hour}
	if err := startFailover(FailoverSpec{Balancer: "elarni-failover", Members: []string{"a", "b", "r"},
		Reserve: []string{"r"}, Missing: []string{"b"}, Targets: []FailoverTarget{{URL: "https://probe.test/204", ExpectedStatus: 204}},
		Transfers: []FailoverTarget{{URL: "https://probe.test/big"}}}, timings); err != nil {
		t.Fatal(err)
	}
	if _, err := newRunningCoreCheck("https://probe.test/204", "b"); errorText(err) != "outbound_not_a_server" {
		t.Fatalf("a check of the missing server before its restore: %s", errorText(err))
	}
	status, _ := ReadFailover()
	restored := marshal(t, object{"tag": "b", "protocol": "socks", "settings": object{"servers": []any{object{"address": "127.0.0.1", "port": 1}}}})
	if err := RestoreFailover(status.RestoreToken, []json.RawMessage{json.RawMessage(restored)}); err != nil {
		t.Fatal(err)
	}
	if _, err := newRunningCoreCheck("https://probe.test/204", "b"); err != nil {
		t.Errorf("a check of the restored server: %s", errorText(err))
	}
}

// A check that names an outbound goes through that outbound, whatever the routing rules say: the
// same page answers "xdns" through the XDNS outbound, "other" through the ordinary server and
// "direct" by the rules, and only the answer the check expects passes.
func TestTaggedCheckGoesThroughTheNamedOutbound(t *testing.T) {
	direct, viaXDNS, viaOther := newCheckTarget(t, "direct", nil), newCheckTarget(t, "xdns", nil), newCheckTarget(t, "other", nil)
	certificate, authority, socks := xdnsTestServer(t, viaXDNS, viaOther)
	runUnadmitted(t, xdnsTestClient(t, certificate, fmt.Sprintf("127.0.0.1:%d", authority), socks))
	page := "http://" + direct.address + "/"
	for _, check := range []struct {
		tag, body string
		samples   int
		want      string
	}{
		{"xdns", "xdns", 0, "no error"},
		{"xdns", "other", 0, "unexpected_response_body"},
		{"xdns", "direct", 0, "unexpected_response_body"},
		{"other", "other", 0, "no error"},
		{"other", "other", 2, "no error"},
		{"other", "xdns", 0, "unexpected_response_body"},
	} {
		if _, _, err := PingRunningCore(context.Background(), check.tag, 15, page, "GET", check.samples, expectBody(check.body)); errorText(err) != check.want {
			t.Errorf("through %q, expecting %q, %d samples: %s, want %s", check.tag, check.body, check.samples, errorText(err), check.want)
		}
	}
	before := viaXDNS.requests.Load()
	limits := nodep.TransferLimits{Total: 15 * time.Second, Idle: 10 * time.Second, Pass: 2048}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if result, err := TransferRunningCore(ctx, "xdns", page+"big", limits); err != nil || result.Verdict != nodep.TransferOK {
		t.Errorf("a transfer check through the XDNS outbound: %q, %s (%v)", result.Verdict, errorText(err), result.Err)
	}
	if viaXDNS.requests.Load() != before+1 || direct.requests.Load() != 0 {
		t.Errorf("the transfer check went elsewhere: %d through XDNS, %d direct", viaXDNS.requests.Load()-before, direct.requests.Load())
	}
}

// Only an outbound that leads to a server can be checked by its tag: one that goes direct, drops,
// answers DNS or leads back into the core says nothing about a server. A check without a tag of a
// core without XDNS stays what it was.
func TestTaggedCheckRefusesWhatIsNoServer(t *testing.T) {
	direct := newCheckTarget(t, "direct", nil)
	if err := RunXrayFromJSON(`{"log":{"loglevel":"none"},"outbounds":[{"tag":"direct","protocol":"freedom"},
		{"tag":"alias","protocol":"Direct"},{"tag":"block","protocol":"blackhole"},{"tag":"drop","protocol":"BLOCK"},
		{"tag":"dns-out","protocol":"dns"},{"tag":"loop","protocol":"loopback","settings":{"inboundTag":"none"}},
		{"tag":"server","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1}]}}]}`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	page := "http://" + direct.address + "/"
	for tag, want := range map[string]string{"direct": "outbound_not_a_server", "alias": "outbound_not_a_server",
		"block": "outbound_not_a_server", "drop": "outbound_not_a_server", "dns-out": "outbound_not_a_server",
		"loop": "outbound_not_a_server", "missing": "unknown_outbound"} {
		if delay, _, err := PingRunningCore(context.Background(), tag, 2, page, "GET", 0, expectBody("direct")); errorText(err) != want || delay != nodep.PingDelayError {
			t.Errorf("a check through %q: %s, want %s", tag, errorText(err), want)
		}
		if result, err := TransferRunningCore(context.Background(), tag, page+"big", nodep.DefaultTransferLimits); errorText(err) != want || result.Verdict != nodep.TransferInconclusive {
			t.Errorf("a transfer check through %q: %s, want %s", tag, errorText(err), want)
		}
	}
	if _, _, err := PingRunningCore(context.Background(), "server", 2, page, "GET", 0, nil); errorText(err) != "invalid_response_contract" {
		t.Errorf("a tagged check without an expected answer: %s", errorText(err))
	}
	if n := direct.requests.Load(); n != 0 {
		t.Errorf("%d requests of the refused checks arrived", n)
	}
	if _, _, err := PingRunningCore(context.Background(), "", 2, page, "GET", 0, expectBody("direct")); err != nil {
		t.Errorf("a check without a tag of a core without XDNS: %v", err)
	}
}

// An answer that arrives after the core's routing was reloaded, or after the core was stopped or
// started again, says nothing about the core that runs now: the check is stale, even when the
// answer is the expected one.
func TestTaggedCheckOfAChangedCoreIsStale(t *testing.T) {
	release := make(chan struct{})
	target := newCheckTarget(t, "held", release)
	// The server: a SOCKS listener whose every connection leaves to the target.
	port := freePort(t)
	exit, err := StartXrayFromJSON(fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,
		"protocol":"socks","settings":{"auth":"noauth"}}],"outbounds":[{"protocol":"freedom","settings":{"redirect":%q}}]}`, port, target.address))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exit.Close() })
	config := func(rules string) string {
		return fmt.Sprintf(`{"log":{"loglevel":"none"},"routing":{"rules":[%s]},"outbounds":[
			{"tag":"server","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":%d}]}},{"tag":"direct","protocol":"freedom"}]}`, rules, port)
	}
	t.Cleanup(func() { _ = StopXray() })
	changes := []struct {
		name  string
		apply func() error
		want  string
	}{
		{"nothing", func() error { return nil }, "no error"},
		{"a routing reload", func() error {
			return ReloadRouting(config(`{"type":"field","domain":["full:moved.test"],"outboundTag":"direct"}`))
		}, "stale_core"},
		{"a restart", func() error {
			if err := StopXray(); err != nil {
				return err
			}
			return RunXrayFromJSON(config(""))
		}, "stale_core"},
		{"a stop", StopXray, "stale_core"},
		// A start, stop or reload under way: it holds the core's lock and has replaced what it
		// replaces when the answer comes, and its generation grows after.
		{"a change under way", nil, "stale_core"},
	}
	for _, change := range changes {
		for _, transfer := range []bool{false, true} {
			_ = StopXray()
			if err := RunXrayFromJSON(config("")); err != nil {
				t.Fatal(err)
			}
			done := make(chan string, 1)
			go func() {
				if transfer {
					limits := nodep.TransferLimits{Total: 5 * time.Second, Idle: 5 * time.Second, Pass: 1024}
					result, err := TransferRunningCore(context.Background(), "server", "http://check.test/big", limits)
					if err == nil && result.Verdict != nodep.TransferOK || err != nil && result.Verdict != nodep.TransferInconclusive {
						err = fmt.Errorf("verdict %q with %v", result.Verdict, err)
					}
					done <- errorText(err)
					return
				}
				delay, _, err := PingRunningCore(context.Background(), "server", 5, "http://check.test/", "GET", 0, expectBody("held"))
				if err != nil && delay != nodep.PingDelayError {
					err = fmt.Errorf("delay %d with %v", delay, err)
				}
				done <- errorText(err)
			}()
			select {
			case <-target.arrived:
			case <-time.After(10 * time.Second):
				t.Fatalf("%s: the check's request did not arrive", change.name)
			}
			if change.apply == nil {
				coreServerMu.Lock()
				release <- struct{}{}
				waited := waitLocking("(*runningCoreCheck).stale(")
				coreGeneration.Add(1)
				coreServerMu.Unlock()
				if !waited {
					t.Errorf("a check (transfer: %v) did not wait for %s", transfer, change.name)
				}
			} else if err := change.apply(); err != nil {
				t.Fatalf("%s: %v", change.name, err)
			} else {
				release <- struct{}{}
			}
			if got := <-done; got != change.want {
				t.Errorf("a check (transfer: %v) that %s happened under: %s, want %s", transfer, change.name, got, change.want)
			}
		}
	}
}

// A tagged check's error reaches the apps, and Go's HTTP client names the check's URL in its errors
// and quotes a header it could not read, a Location or a Content-Length. Such a failure is reported
// by its kind only; the codes of the response contract and of a timeout stay.
func TestTaggedCheckReportsAFailureByItsKindOnly(t *testing.T) {
	quit := make(chan struct{})
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/location":
			w.Header().Set("Location", "/fixture-secret%zz")
			w.WriteHeader(http.StatusFound)
		case "/length":
			if connection, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_, _ = connection.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: fixture-secret\r\n\r\n"))
				_ = connection.Close()
			}
		case "/held":
			select {
			case <-r.Context().Done():
			case <-quit:
			}
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
		default:
			fmt.Fprint(w, "other")
		}
	}))
	t.Cleanup(fixture.Close)
	t.Cleanup(func() { close(quit) })
	port := freePort(t)
	exit, err := StartXrayFromJSON(fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,
		"protocol":"socks","settings":{"auth":"noauth"}}],"outbounds":[{"protocol":"freedom","settings":{"redirect":%q}}]}`,
		port, fixture.Listener.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exit.Close() })
	if err := RunXrayFromJSON(fmt.Sprintf(`{"log":{"loglevel":"none"},"outbounds":[
		{"tag":"server","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":%d}]}}]}`, port)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	for _, check := range []struct {
		path    string
		samples int
		want    string
	}{
		{"/location", 0, "failed"}, {"/location", 2, "failed"}, {"/length", 0, "failed"}, {"/length", 2, "failed"},
		{"/", 0, "unexpected_response_body"}, {"/held", 0, "timeout"},
	} {
		if _, _, err := PingRunningCore(context.Background(), "server", 1, "http://check.test"+check.path, "GET", check.samples, expectBody("expected")); errorText(err) != check.want {
			t.Errorf("%s with %d samples: %s, want %s", check.path, check.samples, errorText(err), check.want)
		}
	}
	// A transfer check's error stays in the core, but the same holds: its verdict and the codes of
	// its own contract stay.
	limits := nodep.TransferLimits{Total: time.Second, Idle: time.Second, Pass: 1024}
	for _, check := range []struct{ path, want string }{
		{"/location", "failed"}, {"/length", "failed"}, {"/missing", "unexpected_response_status"}, {"/", "short_response_body"},
	} {
		result, err := TransferRunningCore(context.Background(), "server", "http://check.test"+check.path, limits)
		if err != nil || result.Verdict != nodep.TransferInconclusive || errorText(result.Err) != check.want {
			t.Errorf("a transfer check of %s: %q, %s, %v; want %s", check.path, result.Verdict, errorText(result.Err), err, check.want)
		}
	}
}
