package router

import (
	"context"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
)

// testHandler is an outbound handler, which answers LoopbackServer for its proxy as the
// proxyman handler does: loopback tells whether it is a SOCKS or HTTP client with its server on
// this device; a remote server, Direct or Block answers false.
type testHandler struct {
	tag      string
	server   net.Destination
	loopback bool
}

func (testHandler) Start() error                              { return nil }
func (testHandler) Close() error                              { return nil }
func (h testHandler) Tag() string                             { return h.tag }
func (testHandler) Dispatch(context.Context, *transport.Link) {}
func (testHandler) SenderSettings() *serial.TypedMessage      { return nil }
func (testHandler) ProxySettings() *serial.TypedMessage       { return nil }
func (h testHandler) LoopbackServer() (net.Destination, bool) { return h.server, h.loopback }

// testHandlers is an outbound manager; it selects for balancers what their selectors name.
type testHandlers map[string]outbound.Handler

func (testHandlers) Type() interface{}                                  { return outbound.ManagerType() }
func (testHandlers) Start() error                                       { return nil }
func (testHandlers) Close() error                                       { return nil }
func (m testHandlers) GetHandler(tag string) outbound.Handler           { return m[tag] }
func (testHandlers) GetDefaultHandler() outbound.Handler                { return nil }
func (testHandlers) AddHandler(context.Context, outbound.Handler) error { return nil }
func (testHandlers) RemoveHandler(context.Context, string) error        { return nil }
func (testHandlers) ListHandlers(context.Context) []outbound.Handler    { return nil }
func (testHandlers) Select(selectors []string) []string                 { return selectors }

var (
	localProxy = net.TCPDestination(net.LocalHostIP, 1080)
	otherProxy = net.TCPDestination(net.LocalHostIP, 1081)
)

func ownProxyHandlers() testHandlers {
	return testHandlers{
		"local-proxy":  testHandler{tag: "local-proxy", server: localProxy, loopback: true},
		"other-proxy":  testHandler{tag: "other-proxy", server: otherProxy, loopback: true},
		"remote-proxy": testHandler{tag: "remote-proxy", server: net.TCPDestination(net.ParseAddress("192.0.2.7"), 1080)},
		"server":       testHandler{tag: "server"},
		"unlisted":     testHandler{tag: "unlisted"},
	}
}

type testOwner struct {
	pid        int
	name, path string
	err        error
}

// Source ports of the test connections, and the programs that own them.
const (
	fromProxy net.Port = 40001 + iota
	fromProxyWorker
	fromCurl
	fromUnfound
	fromAndroidUnknown
	fromProxyOtherCase
	fromProxyStranger
	fromReusedPID
	fromPythonProxy
	fromPythonWorker
	fromPythonScript
)

const (
	proxyPID  = 4242
	curlPID   = 5151
	pythonPID = 6060
)

var (
	proxyServing  = proxyProgram{pid: proxyPID, name: "proxy", path: "/opt/proxy/proxy"}
	pythonServing = proxyProgram{pid: pythonPID, name: "python3", path: "/usr/bin/python3"}
)

var testOwners = map[net.Port]testOwner{
	fromProxy:          {proxyPID, "proxy", "/opt/proxy/proxy", nil},
	fromProxyWorker:    {proxyPID + 1, "proxy", "/opt/proxy/proxy", nil},
	fromCurl:           {curlPID, "curl", "/usr/bin/curl", nil},
	fromUnfound:        {0, "", "", errors.New("connection not found")},
	fromAndroidUnknown: {-1, "-1", "", nil},
	fromProxyOtherCase: {proxyPID + 2, "proxy", "/OPT/Proxy/proxy", nil},
	fromProxyStranger:  {proxyPID + 3, "proxy", "/opt/proxy/proxy", nil},
	// the proxy's PID, which a later program holds since the proxy's answer came in
	fromReusedPID:    {proxyPID, "curl", "/usr/bin/curl", nil},
	fromPythonProxy:  {pythonPID, "python3", "/usr/bin/python3", nil},
	fromPythonWorker: {pythonPID + 1, "python3", "/usr/bin/python3", nil},
	fromPythonScript: {pythonPID + 2, "python3", "/usr/bin/python3", nil},
}

// testParents is who started each test process: the proxies' workers and the program in other
// letters are the proxies' children, the stranger and the other script were started by the shell.
var testParents = map[int]int{
	proxyPID + 1:  proxyPID,
	proxyPID + 2:  proxyPID,
	proxyPID + 3:  1,
	pythonPID + 1: pythonPID,
	pythonPID + 2: 1,
}

// parentsOf makes the parent lookup answer with testParents.
func parentsOf(t *testing.T) {
	t.Helper()
	previous := parentProcess
	parentProcess = func(pid int) (net.Process, bool) {
		parent, ok := testParents[pid]
		if !ok {
			return net.Process{}, false
		}
		return net.Process{PID: parent}, true
	}
	t.Cleanup(func() { parentProcess = previous })
}

// ownersByPort makes the process lookup answer with testOwners and counts its calls.
func ownersByPort(t *testing.T) *atomic.Int32 {
	t.Helper()
	lookups := new(atomic.Int32)
	previous := lookupProcess
	lookupProcess = func(_, _ string, srcPort uint16, _ string, _ uint16) (int, string, string, error) {
		lookups.Add(1)
		owner, ok := testOwners[net.Port(srcPort)]
		if !ok {
			return 0, "", "", errors.New("connection not found")
		}
		return owner.pid, owner.name, owner.path, owner.err
	}
	t.Cleanup(func() { lookupProcess = previous })
	return lookups
}

// testServers answers who serves each loopback proxy and counts the probes.
type testServers struct {
	mu       sync.Mutex
	programs map[net.Destination]proxyProgram
	probes   map[net.Destination]int
}

func newTestServers() *testServers {
	return &testServers{programs: map[net.Destination]proxyProgram{localProxy: proxyServing}, probes: map[net.Destination]int{}}
}

func (s *testServers) serves(server net.Destination) (proxyProgram, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.probes[server]++
	program, ok := s.programs[server]
	return program, ok
}

func (s *testServers) set(server net.Destination, program *proxyProgram) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if program == nil {
		delete(s.programs, server)
	} else {
		s.programs[server] = *program
	}
}

func (s *testServers) asked(server net.Destination) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.probes[server]
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func ownProxyRouter(t *testing.T, config *Config, resolver *countingDNS, serves func(net.Destination) (proxyProgram, bool), clock *testClock) *Router {
	t.Helper()
	r := new(Router)
	if resolver == nil {
		resolver = &countingDNS{}
	}
	common.Must(r.Init(context.Background(), config, resolver, ownProxyHandlers(), nil))
	if r.ownProxies == nil {
		t.Fatal("a router with outbounds has no guard for its loopback proxies")
	}
	r.ownProxies.serves = serves
	r.ownProxies.now = clock.Now
	// The router holds the socket-owner prefetch while it has process rules.
	t.Cleanup(func() {
		r.Close()
		r.ownProxies.refreshes.Wait()
	})
	return r
}

func connectionFrom(port net.Port, outbound *session.Outbound) *routingsession.Context {
	if outbound == nil {
		outbound = &session.Outbound{Target: net.TCPDestination(net.ParseAddress("203.0.113.9"), 443)}
	}
	return &routingsession.Context{Inbound: &session.Inbound{Source: net.TCPDestination(net.LocalHostIP, port)}, Outbound: outbound, Content: &session.Content{}}
}

func routeTag(t *testing.T, r *Router, ctx *routingsession.Context) string {
	t.Helper()
	route, err := r.PickRoute(ctx)
	if err != nil {
		return "error: " + err.Error()
	}
	return route.GetOutboundTag()
}

var allNetworks = []net.Network{net.Network_TCP, net.Network_UDP}

// perAppRules is per-app routing's shape: the listed programs' rule to their target, then the
// rule for the programs that are not listed.
func perAppRules(target isRoutingRule_TargetTag) *Config {
	return &Config{
		Rule: []*RoutingRule{
			{Process: []string{"proxy", "curl", "-1"}, TargetTag: target},
			{Networks: allNetworks, TargetTag: &RoutingRule_Tag{Tag: "unlisted"}},
		},
		BalancingRule: []*BalancingRule{
			{Tag: "pool", OutboundSelector: []string{"local-proxy"}},
			{Tag: "proxies", OutboundSelector: []string{"local-proxy", "other-proxy"}},
			{Tag: "mixed", OutboundSelector: []string{"local-proxy", "server"}},
		},
	}
}

func toTag(tag string) isRoutingRule_TargetTag { return &RoutingRule_Tag{Tag: tag} }

func toBalancer(tag string) isRoutingRule_TargetTag {
	return &RoutingRule_BalancingTag{BalancingTag: tag}
}

// F-12: the user listed proxy.exe with the target 127.0.0.1:1080, where proxy.exe listens, and every
// connection the proxy opened was sent back to it, about 700 a second, until something ran out. A
// process rule is skipped for a connection whose owner serves the rule's loopback proxy; the rules
// after it decide, and every other connection is routed as before.
func TestProcessRuleIsSkippedForTheProgramThatServesItsProxy(t *testing.T) {
	sameInOtherCase := "local-proxy"
	if runtime.GOOS == "windows" {
		sameInOtherCase = "unlisted" // Windows paths compare without letter case, as rules do
	}
	for _, c := range []struct {
		name   string
		target isRoutingRule_TargetTag
		from   net.Port
		tag    string
		probes int
	}{
		{"the proxy's own connection takes the next rule", toTag("local-proxy"), fromProxy, "unlisted", 1},
		{"a worker the proxy started, the same program in another process, takes the next rule", toTag("local-proxy"), fromProxyWorker, "unlisted", 1},
		{"a child with the same path in other letters", toTag("local-proxy"), fromProxyOtherCase, sameInOtherCase, 1},
		{"the same program that the proxy did not start keeps the rule", toTag("local-proxy"), fromProxyStranger, "local-proxy", 1},
		{"the proxy's PID held by another program keeps the rule", toTag("local-proxy"), fromReusedPID, "local-proxy", 1},
		{"another listed program still goes to the proxy", toTag("local-proxy"), fromCurl, "local-proxy", 1},
		{"a connection whose owner was not found keeps the rule", toTag("local-proxy"), fromUnfound, "local-proxy", 0},
		{"Android's unknown owner keeps the rule", toTag("local-proxy"), fromAndroidUnknown, "local-proxy", 0},
		{"a proxy on another host is no loopback proxy", toTag("remote-proxy"), fromProxy, "remote-proxy", 0},
		{"a server outbound is no proxy", toTag("server"), fromProxy, "server", 0},
		{"an outbound that does not exist", toTag("gone"), fromProxy, "gone", 0},
		{"a balancer that can pick only the proxy", toBalancer("pool"), fromProxy, "unlisted", 1},
		{"another listed program through that balancer", toBalancer("pool"), fromCurl, "local-proxy", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			lookups := ownersByPort(t)
			parentsOf(t)
			servers := newTestServers()
			r := ownProxyRouter(t, perAppRules(c.target), nil, servers.serves, &testClock{now: time.Unix(1_700_000_000, 0)})
			if tag := routeTag(t, r, connectionFrom(c.from, nil)); tag != c.tag {
				t.Errorf("routed to %s, want %s", tag, c.tag)
			}
			if probes := servers.asked(localProxy); probes != c.probes {
				t.Errorf("%d probes of the proxy, want %d", probes, c.probes)
			}
			if n := lookups.Load(); n != 1 {
				t.Errorf("%d process lookups for one decision, want 1", n)
			}
		})
	}
}

// A balancer of loopback proxies is skipped only for the program that serves every one of them:
// for another program its pick could still be that program's own port.
func TestBalancerRuleIsSkippedForTheProgramThatServesAllItsProxies(t *testing.T) {
	other := proxyProgram{pid: 777, name: "other", path: "/opt/other/other"}
	for _, c := range []struct {
		name  string
		other proxyProgram
		tags  []string
	}{
		{"the program serves both proxies", proxyServing, []string{"unlisted"}},
		{"another program serves one of them", other, []string{"local-proxy", "other-proxy"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ownersByPort(t)
			servers := newTestServers()
			servers.set(otherProxy, &c.other)
			r := ownProxyRouter(t, perAppRules(toBalancer("proxies")), nil, servers.serves, &testClock{now: time.Unix(1_700_000_000, 0)})
			if tag := routeTag(t, r, connectionFrom(fromProxy, nil)); !slices.Contains(c.tags, tag) {
				t.Errorf("routed to %s, want one of %v", tag, c.tags)
			}
		})
	}
}

// Rules without a process condition take no guard, nor do process rules whose target can lead to
// anything but loopback proxies: their routing costs what it did.
func TestOnlyProcessRulesToLoopbackProxiesCarryTheGuard(t *testing.T) {
	config := perAppRules(toTag("local-proxy"))
	config.Rule = append(config.Rule,
		&RoutingRule{Process: []string{"curl"}, TargetTag: toBalancer("pool")},
		&RoutingRule{Process: []string{"curl"}, TargetTag: toBalancer("proxies")},
		&RoutingRule{Process: []string{"curl"}, TargetTag: toBalancer("mixed")},
		&RoutingRule{Process: []string{"curl"}, TargetTag: toTag("server")},
	)
	names := []string{"the process rule", "the catch-all", "a balancer of the proxy", "a balancer of two proxies", "a balancer of a proxy and a server", "a process rule to a server"}
	want := []bool{true, false, true, true, false, false}
	r := ownProxyRouter(t, config, nil, newTestServers().serves, &testClock{})
	check := func(when string) {
		t.Helper()
		for i, rule := range r.loadState().ownRules {
			if guarded := rule.skip != nil; guarded != want[i] {
				t.Errorf("%s: %s guarded: %t, want %t", when, names[i], guarded, want[i])
			}
		}
	}
	check("loaded")
	if err := r.ReloadRules(config, false); err != nil {
		t.Fatal(err)
	}
	check("reloaded")

	// A balancer can also pick its fallback. Built here, as one with a fallback needs a running
	// core's observatory.
	for _, c := range []struct {
		name      string
		selectors []string
		fallback  string
		guarded   bool
	}{
		{"a fallback to a server", []string{"local-proxy"}, "server", false},
		{"a fallback to the proxy", []string{"local-proxy"}, "local-proxy", true},
		{"nothing to select, a fallback to the proxy", nil, "local-proxy", true},
		{"nothing to select, no fallback: the first outbound", nil, "", false},
	} {
		rule := &Rule{matchesProcess: true, Balancer: &Balancer{selectors: c.selectors, ohm: ownProxyHandlers(), fallbackTag: c.fallback}}
		r.ownProxies.guard(rule)
		if guarded := rule.skip != nil; guarded != c.guarded {
			t.Errorf("%s: guarded %t, want %t", c.name, guarded, c.guarded)
		}
	}
}

// The core adds its outbounds after the router loaded its rules: the guard is settled when the
// router starts, and the rules that decisions may already use are replaced, not changed.
func TestTheGuardIsSettledWhenTheRouterStarts(t *testing.T) {
	ownersByPort(t)
	handlers := testHandlers{}
	r := new(Router)
	common.Must(r.Init(context.Background(), perAppRules(toTag("local-proxy")), &countingDNS{}, handlers, nil))
	t.Cleanup(func() { r.Close() })
	r.ownProxies.serves = newTestServers().serves
	r.ownProxies.now = (&testClock{now: time.Unix(1_700_000_000, 0)}).Now
	loaded := r.loadState().ownRules
	if loaded[0].skip != nil {
		t.Fatal("the process rule is guarded before its outbound exists")
	}
	maps.Copy(handlers, ownProxyHandlers())
	common.Must(r.Start())
	if (r.loadState().ownRules)[0].skip == nil {
		t.Fatal("the process rule is not guarded once the router started")
	}
	if loaded[0].skip != nil {
		t.Error("the rule in use was changed")
	}
	if tag := routeTag(t, r, connectionFrom(fromProxy, nil)); tag != "unlisted" {
		t.Errorf("the proxy's own connection routed to %s, want unlisted", tag)
	}
}

// The proxy runs under an interpreter: its workers are the interpreter too, and so is every other
// script on the device. Only the proxy and what it started skip its rule.
func TestOtherScriptsOfTheProxysInterpreterKeepTheRule(t *testing.T) {
	for _, c := range []struct {
		name string
		from net.Port
		tag  string
	}{
		{"the proxy", fromPythonProxy, "unlisted"},
		{"a worker the proxy started", fromPythonWorker, "unlisted"},
		{"another script", fromPythonScript, "local-proxy"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ownersByPort(t)
			parentsOf(t)
			servers := newTestServers()
			servers.set(localProxy, &pythonServing)
			config := &Config{Rule: []*RoutingRule{
				{Process: []string{"python3"}, TargetTag: toTag("local-proxy")},
				{Networks: allNetworks, TargetTag: toTag("unlisted")},
			}}
			r := ownProxyRouter(t, config, nil, servers.serves, &testClock{now: time.Unix(1_700_000_000, 0)})
			if tag := routeTag(t, r, connectionFrom(c.from, nil)); tag != c.tag {
				t.Errorf("routed to %s, want %s", tag, c.tag)
			}
		})
	}
}

// Which process is the proxy: the probed PID unless the owner's path says that PID now runs another
// program; a process the proxy started with the same executable; without paths (Android), the PID.
func TestTheProxyProgramIsItsProcessAndWhatItStarted(t *testing.T) {
	parentsOf(t)
	for _, c := range []struct {
		name    string
		program proxyProgram
		pid     int
		path    string
		runs    bool
	}{
		{"the probed process", proxyServing, proxyPID, "/opt/proxy/proxy", true},
		{"the probed PID without a path", proxyServing, proxyPID, "", true},
		{"a probe without a path", proxyProgram{pid: proxyPID, name: "proxy"}, proxyPID, "/opt/proxy/proxy", true},
		{"the probed PID in another program", proxyServing, proxyPID, "/usr/bin/curl", false},
		{"a child with the same path", proxyServing, proxyPID + 1, "/opt/proxy/proxy", true},
		{"a child with another path", proxyServing, proxyPID + 1, "/usr/bin/curl", false},
		{"a child without a path", proxyServing, proxyPID + 1, "", false},
		{"the same path, started by another", proxyServing, proxyPID + 3, "/opt/proxy/proxy", false},
		{"the same path, parent unknown", proxyServing, 9999, "/opt/proxy/proxy", false},
		{"no owner", proxyServing, 0, "/opt/proxy/proxy", false},
		{"Android's unknown owner", proxyProgram{pid: -1, name: "-1"}, -1, "", false},
	} {
		if runs := c.program.runs(c.pid, c.path); runs != c.runs {
			t.Errorf("%s: runs %t, want %t", c.name, runs, c.runs)
		}
	}
}

type warningsTap struct {
	mu       sync.Mutex
	messages []string
}

func tapWarnings(t *testing.T) *warningsTap {
	tap := &warningsTap{}
	log.SetTap(func(m log.Message) {
		if g, ok := m.(*log.GeneralMessage); ok && g.Severity == log.Severity_Warning {
			tap.mu.Lock()
			tap.messages = append(tap.messages, fmt.Sprint(g.Content))
			tap.mu.Unlock()
		}
	}, func() log.Severity { return log.Severity_Warning })
	t.Cleanup(func() { log.SetTap(nil, nil) })
	return tap
}

func (w *warningsTap) count(part string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, m := range w.messages {
		if strings.Contains(m, part) {
			n++
		}
	}
	return n
}

// Who serves a proxy stands for 15 seconds, "nobody" and a program missed once for 1 second; an
// older answer is used once more while it is asked again. The user is told once per 15 seconds per proxy.
func TestTheProgramServingAProxyIsAskedAgainWhenItsAnswerAges(t *testing.T) {
	ownersByPort(t)
	warnings := tapWarnings(t)
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	servers := newTestServers()
	r := ownProxyRouter(t, perAppRules(toTag("local-proxy")), nil, servers.serves, clock)
	const told = "is the proxy this rule sends it to; the rule is skipped for it"
	step := func(name string, advance time.Duration, tag string, probes, warned int) {
		t.Helper()
		clock.advance(advance)
		if got := routeTag(t, r, connectionFrom(fromProxy, nil)); got != tag {
			t.Errorf("%s: routed to %s, want %s", name, got, tag)
		}
		r.ownProxies.refreshes.Wait()
		if got := servers.asked(localProxy); got != probes {
			t.Errorf("%s: %d probes, want %d", name, got, probes)
		}
		if got := warnings.count(told); got != warned {
			t.Errorf("%s: %d warnings, want %d", name, got, warned)
		}
	}
	step("the first connection asks", 0, "unlisted", 1, 1)
	step("the answer is kept", 14*time.Second, "unlisted", 1, 1)
	step("an answer 15 s old is asked again", time.Second, "unlisted", 2, 2)
	servers.set(localProxy, nil)
	step("still kept when the proxy stops", 14*time.Second, "unlisted", 2, 2)
	step("used once more while asked again", time.Second, "unlisted", 3, 3)
	step("one miss is asked again a second later", time.Second, "unlisted", 4, 3)
	step("nobody serves it", 0, "local-proxy", 4, 3)
	step("nobody is kept for a second", 900*time.Millisecond, "local-proxy", 4, 3)
	step("and asked again after it", 100*time.Millisecond, "local-proxy", 5, 3)
	servers.set(localProxy, &proxyServing)
	step("the proxy is back, nobody is used once more", time.Second, "local-proxy", 6, 3)
	step("the proxy's answer is in", 0, "unlisted", 6, 3)
	step("not told again within 15 s", 11*time.Second, "unlisted", 6, 3)
	step("told again 15 s after the last time", time.Second, "unlisted", 6, 4)
	warnings.mu.Lock()
	defer warnings.mu.Unlock()
	if len(warnings.messages) == 0 || !strings.Contains(warnings.messages[0], "/opt/proxy/proxy") || !strings.Contains(warnings.messages[0], localProxy.NetAddr()) {
		t.Errorf("the warning does not name the program and the proxy: %q", warnings.messages)
	}
}

// On a busy machine a probe can run out of time. One miss leaves a known proxy its program, or the
// proxy's connections would go back to it until the next answer; a second miss in a row does not.
func TestOneMissedProbeKeepsTheKnownProgram(t *testing.T) {
	ownersByPort(t)
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	servers := newTestServers()
	r := ownProxyRouter(t, perAppRules(toTag("local-proxy")), nil, servers.serves, clock)
	for _, step := range []struct {
		name    string
		advance time.Duration
		serving *proxyProgram // what a probe finds, nil for a miss
		tag     string
		probes  int
	}{
		{"the first connection asks", 0, &proxyServing, "unlisted", 1},
		{"a repeat probe misses", proxyOwnerFresh, nil, "unlisted", 2},
		{"the program is kept", proxyNoOwnerFresh - 1, &proxyServing, "unlisted", 2},
		{"and asked again a second after the miss", 1, &proxyServing, "unlisted", 3},
		{"found, it stands for 15 s again", proxyOwnerFresh - 1, nil, "unlisted", 3},
		{"a later miss is a first one", 1, nil, "unlisted", 4},
		{"the second miss in a row", proxyNoOwnerFresh, nil, "unlisted", 5},
		{"means nobody", 0, nil, "local-proxy", 5},
	} {
		clock.advance(step.advance)
		servers.set(localProxy, step.serving)
		if tag := routeTag(t, r, connectionFrom(fromProxy, nil)); tag != step.tag {
			t.Errorf("%s: routed to %s, want %s", step.name, tag, step.tag)
		}
		r.ownProxies.refreshes.Wait()
		if probes := servers.asked(localProxy); probes != step.probes {
			t.Errorf("%s: %d probes, want %d", step.name, probes, step.probes)
		}
	}
}

// Decisions for one proxy wait for one probe, and a probe holds back no decision for another proxy.
func TestConcurrentDecisionsShareOneProbe(t *testing.T) {
	const decisions = 8
	lookups := ownersByPort(t)
	looked := make(chan struct{})
	counted := lookupProcess
	var once sync.Once
	lookupProcess = func(network, srcIP string, srcPort uint16, dstIP string, dstPort uint16) (int, string, string, error) {
		pid, name, path, err := counted(network, srcIP, srcPort, dstIP, dstPort)
		if lookups.Load() == decisions {
			once.Do(func() { close(looked) })
		}
		return pid, name, path, err
	}
	release := make(chan struct{})
	servers := newTestServers()
	servers.set(otherProxy, &proxyProgram{pid: 777, name: "other", path: "/opt/other/other"})
	serves := func(server net.Destination) (proxyProgram, bool) {
		if server == localProxy {
			<-release
		}
		return servers.serves(server)
	}
	config := &Config{Rule: []*RoutingRule{
		{Process: []string{"proxy"}, TargetTag: toTag("local-proxy")},
		{Process: []string{"curl"}, TargetTag: toTag("other-proxy")},
		{Networks: allNetworks, TargetTag: toTag("unlisted")},
	}}
	r := ownProxyRouter(t, config, nil, serves, &testClock{now: time.Unix(1_700_000_000, 0)})

	tags := make(chan string, decisions)
	var wg sync.WaitGroup
	for range decisions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			route, err := r.PickRoute(connectionFrom(fromProxy, nil))
			if err != nil {
				tags <- err.Error()
				return
			}
			tags <- route.GetOutboundTag()
		}()
	}
	<-looked // every decision looked its owner up and waits for the one probe

	other := make(chan string, 1)
	go func() { other <- routeTag(t, r, connectionFrom(fromCurl, nil)) }()
	select {
	case tag := <-other:
		if tag != "other-proxy" {
			t.Errorf("curl routed to %s, want other-proxy", tag)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a decision for another proxy waited for this proxy's probe")
	}

	close(release)
	wg.Wait()
	close(tags)
	for tag := range tags {
		if tag != "unlisted" {
			t.Errorf("the proxy's connection routed to %s, want unlisted", tag)
		}
	}
	if probes := servers.asked(localProxy); probes != 1 {
		t.Errorf("%d probes for %d concurrent decisions, want 1", probes, decisions)
	}
}

// An answer that aged is used while one probe asks again in the background: decisions do not wait
// for that probe, and they do not start one each.
func TestAnAgedAnswerIsUsedWhileItIsAskedAgain(t *testing.T) {
	ownersByPort(t)
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	servers := newTestServers()
	var probes atomic.Int32
	asking, release := make(chan struct{}), make(chan struct{})
	serves := func(server net.Destination) (proxyProgram, bool) {
		if probes.Add(1) == 2 {
			close(asking)
			<-release
		}
		return servers.serves(server)
	}
	r := ownProxyRouter(t, perAppRules(toTag("local-proxy")), nil, serves, clock)
	if tag := routeTag(t, r, connectionFrom(fromProxy, nil)); tag != "unlisted" {
		t.Fatalf("the proxy's own connection routed to %s, want unlisted", tag)
	}
	clock.advance(proxyOwnerFresh)
	servers.set(localProxy, &proxyProgram{pid: 777, name: "other", path: "/opt/other/other"})

	const decisions = 16
	tags := make(chan string, decisions)
	var wg sync.WaitGroup
	for range decisions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tags <- routeTag(t, r, connectionFrom(fromProxy, nil))
		}()
	}
	decided := make(chan struct{})
	go func() {
		wg.Wait()
		close(decided)
	}()
	select {
	case <-decided:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("decisions waited for the probe of an aged answer")
	}
	select {
	case <-asking:
	case <-time.After(10 * time.Second):
		t.Fatal("the aged answer was not asked again")
	}
	close(tags)
	for tag := range tags {
		if tag != "unlisted" {
			t.Errorf("a decision during the probe routed to %s, want unlisted by the old answer", tag)
		}
	}
	close(release)
	r.ownProxies.refreshes.Wait()
	if n := probes.Load(); n != 2 {
		t.Errorf("%d probes, want 2: one more for all decisions with the aged answer", n)
	}
	if tag := routeTag(t, r, connectionFrom(fromProxy, nil)); tag != "local-proxy" {
		t.Errorf("after the probe routed to %s, want local-proxy: another program serves the proxy now", tag)
	}
}

// The rule is skipped in every pass of IPIfNonMatch: the first, the second pass of the rules ahead
// of a fallback, the final pass with resolved addresses, and the name-only pass of a sniffed name.
func TestProcessRuleIsSkippedInEveryPass(t *testing.T) {
	inside, err := geodata.ParseIPRules([]string{"10.0.0.0/8"})
	common.Must(err)
	listed := func(after ...*RoutingRule) *Config {
		return &Config{DomainStrategy: Config_IpIfNonMatch, Rule: append([]*RoutingRule{
			{Process: []string{"proxy", "curl"}, TargetTag: toTag("local-proxy")},
		}, after...)}
	}
	fallback := listed(&RoutingRule{Networks: allNetworks, TargetTag: toTag("unlisted"), Fallback: true})
	resolved := listed(&RoutingRule{Ip: inside, TargetTag: toTag("inside")})
	catchAll := listed(&RoutingRule{Networks: allNetworks, TargetTag: toTag("unlisted")})
	named := func() *session.Outbound {
		return &session.Outbound{Target: net.TCPDestination(net.DomainAddress("app.test"), 443)}
	}
	sniffed := func() *session.Outbound {
		dialed := net.TCPDestination(net.ParseAddress("198.51.100.7"), 443)
		return &session.Outbound{Target: dialed, OriginalTarget: dialed, RouteTarget: net.TCPDestination(net.DomainAddress("app.test"), 443)}
	}
	for _, c := range []struct {
		name     string
		config   *Config
		outbound func() *session.Outbound
		from     net.Port
		tag      string
	}{
		{"the rules ahead of a fallback", fallback, named, fromProxy, "unlisted"},
		{"the rules ahead of a fallback, another program", fallback, named, fromCurl, "local-proxy"},
		{"the final pass with resolved addresses", resolved, named, fromProxy, "inside"},
		{"the final pass, another program", resolved, named, fromCurl, "local-proxy"},
		{"a sniffed name's first pass", catchAll, sniffed, fromProxy, "unlisted"},
		{"a sniffed name's first pass, another program", catchAll, sniffed, fromCurl, "local-proxy"},
	} {
		t.Run(c.name, func(t *testing.T) {
			lookups := ownersByPort(t)
			resolver := &countingDNS{answers: map[string]string{"app.test": "10.1.2.3"}}
			r := ownProxyRouter(t, c.config, resolver, newTestServers().serves, &testClock{now: time.Unix(1_700_000_000, 0)})
			if tag := routeTag(t, r, connectionFrom(c.from, c.outbound())); tag != c.tag {
				t.Errorf("routed to %s, want %s", tag, c.tag)
			}
			if n := lookups.Load(); n != 1 {
				t.Errorf("%d process lookups for one decision, want 1", n)
			}
		})
	}
}

// A reload that puts a loopback proxy in place of a closed outbound as it publishes its rules guards
// those rules against the program that serves the proxy, not against the closed outbound before it;
// a reload whose rules do not build publishes nothing.
func TestReloadPublishingGuardsAgainstThePublishedOutbounds(t *testing.T) {
	ownersByPort(t)
	parentsOf(t)
	handlers := ownProxyHandlers()
	handlers["local-proxy"] = testHandler{tag: "local-proxy"}
	servers := newTestServers()
	r := new(Router)
	common.Must(r.Init(context.Background(), &Config{}, &countingDNS{}, handlers, nil))
	r.ownProxies.serves = servers.serves
	r.ownProxies.now = (&testClock{now: time.Unix(1_700_000_000, 0)}).Now
	t.Cleanup(func() {
		r.Close()
		r.ownProxies.refreshes.Wait()
	})
	broken := perAppRules(toTag("local-proxy"))
	broken.Rule = append(broken.Rule, &RoutingRule{Networks: allNetworks, TargetTag: toBalancer("nowhere")})
	published := 0
	publish := func() {
		published++
		handlers["local-proxy"] = testHandler{tag: "local-proxy", server: localProxy, loopback: true}
	}
	if err := r.ReloadPublishing(broken, nil, publish); err == nil || published != 0 {
		t.Fatalf("a reload whose rules do not build: %v, published %d times", err, published)
	}
	if err := r.ReloadPublishing(perAppRules(toTag("local-proxy")), nil, publish); err != nil || published != 1 {
		t.Fatalf("reload: %v, published %d times", err, published)
	}
	if tag := routeTag(t, r, connectionFrom(fromProxy, nil)); tag != "unlisted" {
		t.Errorf("the proxy's own connection went to %s", tag)
	}
	if tag := routeTag(t, r, connectionFrom(fromCurl, nil)); tag != "local-proxy" {
		t.Errorf("another listed program went to %s", tag)
	}
}

func TestReloadPublishingWithPolicyGuardsAgainstPublishedAndRemovedOutbounds(t *testing.T) {
	ownersByPort(t)
	parentsOf(t)
	handlers := ownProxyHandlers()
	handlers["elarni-policy-block"] = testHandler{tag: "elarni-policy-block"}
	handlers["member-a"] = testHandler{tag: "member-a"}
	handlers["local-proxy"] = testHandler{tag: "local-proxy", server: localProxy, loopback: true}
	servers := newTestServers()

	makePolicyPerApp := func(appTarget string) *Config {
		cfg := perAppRules(toTag(appTarget))
		cfg.BalancingRule = append(cfg.BalancingRule, &BalancingRule{
			Tag:              "g1",
			OutboundSelector: []string{"elarni-exact:elarni-policy-block"},
		})
		return cfg
	}

	r := new(Router)
	common.Must(r.Init(context.Background(), makePolicyPerApp("local-proxy"), &countingDNS{}, handlers, nil))
	r.ownProxies.serves = servers.serves
	r.ownProxies.now = (&testClock{now: time.Unix(1_700_000_000, 0)}).Now
	t.Cleanup(func() {
		r.Close()
		r.ownProxies.refreshes.Wait()
	})
	common.Must(r.Start())
	common.Must2(r.InstallPolicyGroups(PolicyConfig{
		Revision: 1,
		BlockTag: "elarni-policy-block",
		Groups:   []PolicyGroupConfig{{Balancer: "g1", Member: "member-a", Members: []string{"member-a"}}},
	}))

	// Invalid policy reload must not invoke publish.
	published := 0
	badPolicy := &PolicyConfig{
		Revision: 2,
		BlockTag: "elarni-policy-block",
		Groups:   []PolicyGroupConfig{{Balancer: "missing-group", Member: "member-a", Members: []string{"member-a"}}},
	}
	if err := r.ReloadPublishingWithPolicy(makePolicyPerApp("local-proxy-2"), nil, badPolicy, func() {
		published++
	}); err == nil || published != 0 {
		t.Fatalf("invalid policy reload: err=%v published=%d", err, published)
	}

	// Valid ReloadPublishingWithPolicy removes local-proxy and publishes local-proxy-2 as a loopback proxy.
	goodPolicy := &PolicyConfig{
		Revision: 2,
		BlockTag: "elarni-policy-block",
		Groups:   []PolicyGroupConfig{{Balancer: "g1", Member: "member-a", Members: []string{"member-a"}}},
	}
	err := r.ReloadPublishingWithPolicy(makePolicyPerApp("local-proxy-2"), nil, goodPolicy, func() {
		published++
		delete(handlers, "local-proxy")
		handlers["local-proxy-2"] = testHandler{tag: "local-proxy-2", server: localProxy, loopback: true}
	})
	if err != nil || published != 1 {
		t.Fatalf("ReloadPublishingWithPolicy failed: err=%v published=%d", err, published)
	}
	if tag := routeTag(t, r, connectionFrom(fromProxy, nil)); tag != "unlisted" {
		t.Errorf("loopback proxy's own connection went to %s after ReloadPublishingWithPolicy, want unlisted", tag)
	}
	if tag := routeTag(t, r, connectionFrom(fromCurl, nil)); tag != "local-proxy-2" {
		t.Errorf("listed program went to %s after ReloadPublishingWithPolicy, want local-proxy-2", tag)
	}
	if sel, ok := r.PolicySelection("g1"); !ok || sel.EffectiveTag != "member-a" {
		t.Fatalf("policy selection g1 = (%+v, %v), want member-a", sel, ok)
	}
}
