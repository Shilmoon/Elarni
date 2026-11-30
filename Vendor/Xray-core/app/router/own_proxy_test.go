package router

import (
	"context"
	"fmt"
	"runtime"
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
)

const (
	proxyPID = 4242
	curlPID  = 5151
)

var proxyServing = proxyProgram{pid: proxyPID, name: "proxy", path: "/opt/proxy/proxy"}

var testOwners = map[net.Port]testOwner{
	fromProxy:          {proxyPID, "proxy", "/opt/proxy/proxy", nil},
	fromProxyWorker:    {proxyPID + 1, "proxy", "/opt/proxy/proxy", nil},
	fromCurl:           {curlPID, "curl", "/usr/bin/curl", nil},
	fromUnfound:        {0, "", "", errors.New("connection not found")},
	fromAndroidUnknown: {-1, "-1", "", nil},
	fromProxyOtherCase: {proxyPID + 2, "proxy", "/OPT/Proxy/proxy", nil},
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
	t.Cleanup(func() { r.Close() })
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
		BalancingRule: []*BalancingRule{{Tag: "pool", OutboundSelector: []string{"local-proxy"}}},
	}
}

func toTag(tag string) isRoutingRule_TargetTag { return &RoutingRule_Tag{Tag: tag} }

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
		{"a worker of the proxy, the same program in another process, takes the next rule", toTag("local-proxy"), fromProxyWorker, "unlisted", 1},
		{"the same path in other letters", toTag("local-proxy"), fromProxyOtherCase, sameInOtherCase, 1},
		{"another listed program still goes to the proxy", toTag("local-proxy"), fromCurl, "local-proxy", 1},
		{"a connection whose owner was not found keeps the rule", toTag("local-proxy"), fromUnfound, "local-proxy", 0},
		{"Android's unknown owner keeps the rule", toTag("local-proxy"), fromAndroidUnknown, "local-proxy", 0},
		{"a proxy on another host is no loopback proxy", toTag("remote-proxy"), fromProxy, "remote-proxy", 0},
		{"a server outbound is no proxy", toTag("server"), fromProxy, "server", 0},
		{"an outbound that does not exist", toTag("gone"), fromProxy, "gone", 0},
		{"a balancer's rule is not read", &RoutingRule_BalancingTag{BalancingTag: "pool"}, fromProxy, "local-proxy", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			lookups := ownersByPort(t)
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

// Rules without a process condition, and balancers' rules, take no guard: their routing costs what
// it did.
func TestOnlyProcessRulesToAnOutboundCarryTheGuard(t *testing.T) {
	config := perAppRules(toTag("local-proxy"))
	config.Rule = append(config.Rule, &RoutingRule{Process: []string{"curl"}, TargetTag: &RoutingRule_BalancingTag{BalancingTag: "pool"}})
	r := ownProxyRouter(t, config, nil, newTestServers().serves, &testClock{})
	rules := *r.rules.Load()
	if rules[0].skip == nil || rules[1].skip != nil || rules[2].skip != nil {
		t.Fatalf("guards on the process rule, the catch-all, the balancer's rule: %t %t %t", rules[0].skip != nil, rules[1].skip != nil, rules[2].skip != nil)
	}
	if err := r.ReloadRules(config, false); err != nil {
		t.Fatal(err)
	}
	if rules := *r.rules.Load(); rules[0].skip == nil {
		t.Fatal("a reload dropped the guard")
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

// Who serves a proxy is kept for 15 seconds, "nobody" for 1 second, and the user is told once per
// 15 seconds per proxy.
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
	step("nobody serves it", time.Second, "local-proxy", 3, 2)
	step("nobody is kept for a second", 900*time.Millisecond, "local-proxy", 3, 2)
	step("and asked again after it", 100*time.Millisecond, "local-proxy", 4, 2)
	servers.set(localProxy, &proxyServing)
	step("the proxy is back, told again 15 s after the last time", time.Second, "unlisted", 5, 3)
	step("not told again within 15 s", 13*time.Second, "unlisted", 5, 3)
	warnings.mu.Lock()
	defer warnings.mu.Unlock()
	if len(warnings.messages) == 0 || !strings.Contains(warnings.messages[0], "/opt/proxy/proxy") || !strings.Contains(warnings.messages[0], localProxy.NetAddr()) {
		t.Errorf("the warning does not name the program and the proxy: %q", warnings.messages)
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
