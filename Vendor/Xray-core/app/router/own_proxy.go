package router

import (
	"context"
	gonet "net"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/flightrecorder"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/routing/dns"
	routingsession "github.com/xtls/xray-core/features/routing/session"
)

// Elarni: a per-app rule can send a program to a SOCKS or HTTP proxy on this device. When the
// listed program is that proxy, every connection it opened was sent back to it, thousands in a few
// seconds, until something ran out. A process rule is skipped for a connection whose owner is the
// program that serves the rule's loopback proxy, so the rules after it route that connection.

const (
	// How long the program found serving a proxy's port stands, and how long "nobody" does, or a
	// program whose repeat probe found nobody once; an older answer is still used while a new
	// probe runs. The user is told once per proxyOwnerFresh per proxy.
	proxyOwnerFresh   = 15 * time.Second
	proxyNoOwnerFresh = time.Second
	// The probe's connection to the proxy, and how long it asks who accepted that connection.
	proxyProbeDial   = 250 * time.Millisecond
	proxyProbeSettle = 100 * time.Millisecond
)

// loopbackServer is an outbound handler that tells whether its proxy is a SOCKS or HTTP client
// whose one server is on this device (proxyman's Handler asks its proxy). Routing asks the handler,
// not the proxy, because the proxy packages import the dispatcher, whose tests import the router.
type loopbackServer interface {
	LoopbackServer() (net.Destination, bool)
}

// proxyProgram is the program that serves a loopback proxy's port, as the process finder names it.
type proxyProgram struct {
	pid        int
	name, path string
}

// runs reports whether a connection's owner, as the process finder named it, is this program: the
// probed process itself, unless the owner's path, where both are known, says the PID now belongs
// to another program; or a process it started that runs the same executable (a proxy that forks
// workers). Another process of the same executable, such as another script of the interpreter the
// proxy runs under, is not. Android's finder names apps by UID, without a path.
func (p proxyProgram) runs(pid int, path string) bool {
	if pid <= 0 {
		return false
	}
	samePath := path != "" && p.path != "" && normalPath(path, runtime.GOOS) == normalPath(p.path, runtime.GOOS)
	if pid == p.pid {
		return samePath || path == "" || p.path == ""
	}
	if !samePath {
		return false
	}
	parent, ok := parentProcess(pid)
	return ok && parent.PID == p.pid
}

// proxyGuard knows who serves the loopback proxies that process rules send programs to.
type proxyGuard struct {
	ohm outbound.Manager
	// serves finds the program that serves a server; now is the clock. Tests replace both.
	serves func(server net.Destination) (proxyProgram, bool)
	now    func() time.Time

	mu      sync.Mutex
	answers map[net.Destination]*proxyAnswer
	told    map[net.Destination]time.Time
	// refreshes counts the probes that run for a newer answer while decisions use the old one;
	// tests wait for them
	refreshes sync.WaitGroup
}

// proxyAnswer is who serves one proxy. ready closes once the first probe's answer is in; from then
// on the fields are read and written under the guard's lock.
type proxyAnswer struct {
	ready   chan struct{}
	program proxyProgram
	found   bool
	at      time.Time
	// missed tells that the last probe found nobody and program is from the one before it
	missed bool
	// refreshing tells that a probe for a newer answer runs
	refreshing bool
}

func newProxyGuard(ohm outbound.Manager) *proxyGuard {
	return &proxyGuard{
		ohm: ohm,
		serves: func(server net.Destination) (proxyProgram, bool) {
			return proxyServerProgram(server, proxyProbeDial, proxyProbeSettle)
		},
		now:     time.Now,
		answers: map[net.Destination]*proxyAnswer{},
		told:    map[net.Destination]time.Time{},
	}
}

// guard sets the skip function of a process rule, not yet in use, from the outbounds as they are
// now: a rule whose target can lead only to loopback proxies is skipped for a connection of the
// program that serves them, and any other rule is left without one, so its decisions cost what
// they did. The router calls it when it loads rules and when it starts, after the core added its
// outbounds; an outbound added or removed by other means takes effect at the next reload.
func (g *proxyGuard) guard(rule *Rule) {
	rule.skip = nil
	if !rule.matchesProcess {
		return
	}
	if servers := g.loopbackServers(rule); len(servers) != 0 {
		rule.skip = func(ctx routing.Context) bool { return g.skips(servers, ctx) }
	}
}

// loopbackServers returns the servers of the loopback proxies that rule's target can lead to, or
// nil when it can lead to an outbound that is none. A balancer can pick any outbound its selectors
// select now, and its fallback; one that has neither leads to the core's first outbound.
func (g *proxyGuard) loopbackServers(rule *Rule) []net.Destination {
	var tags []string
	if rule.Balancer != nil {
		// a balancer that cannot select picks its fallback
		if selected, err := rule.Balancer.SelectOutbounds(); err == nil {
			tags = selected
		}
		if rule.Balancer.fallbackTag != "" {
			tags = append(tags, rule.Balancer.fallbackTag)
		}
	} else if rule.Tag != "" {
		tags = []string{rule.Tag}
	}
	var servers []net.Destination
	for _, tag := range tags {
		handler, ok := g.ohm.GetHandler(tag).(loopbackServer)
		if !ok {
			return nil
		}
		server, ok := handler.LoopbackServer()
		if !ok {
			return nil
		}
		if !slices.Contains(servers, server) {
			servers = append(servers, server)
		}
	}
	return servers
}

// skips reports whether a process rule to the loopback proxies at servers, which matched ctx, is
// skipped for it: the program that serves every one of them owns the connection. It reads the
// owner the rule's process condition looked up for this decision.
func (g *proxyGuard) skips(servers []net.Destination, ctx routing.Context) bool {
	decision := routingSession(ctx)
	if decision == nil {
		return false
	}
	pid, name, path, err, looked := decision.LookedUpProcess()
	if !looked || err != nil || pid <= 0 {
		return false
	}
	for _, server := range servers {
		program, found := g.server(server)
		if !found || !program.runs(pid, path) {
			return false
		}
	}
	for _, server := range servers {
		g.tell(server, pid, name, path, ctx.GetNetwork())
	}
	return true
}

// server returns who serves server. The first decision for a proxy probes it, and decisions that
// ask meanwhile wait for that probe. An answer that has aged is still returned while one probe
// runs in the background for a newer one. The lock is never held during a probe, so decisions for
// other proxies do not wait.
func (g *proxyGuard) server(server net.Destination) (proxyProgram, bool) {
	g.mu.Lock()
	answer := g.answers[server]
	if answer == nil {
		answer = &proxyAnswer{ready: make(chan struct{})}
		g.answers[server] = answer
		g.mu.Unlock()
		program, found := g.serves(server)
		g.mu.Lock()
		answer.program, answer.found, answer.at = program, found, g.now()
		g.mu.Unlock()
		close(answer.ready)
		return program, found
	}
	select {
	case <-answer.ready:
	default:
		g.mu.Unlock()
		<-answer.ready
		g.mu.Lock()
	}
	program, found := answer.program, answer.found
	fresh := proxyNoOwnerFresh
	if found && !answer.missed {
		fresh = proxyOwnerFresh
	}
	if !answer.refreshing && g.now().Sub(answer.at) >= fresh {
		answer.refreshing = true
		g.refreshes.Add(1)
		go g.refresh(server, answer)
	}
	g.mu.Unlock()
	return program, found
}

// refresh probes server again for answer, which decisions use meanwhile. A busy machine can take
// longer than the probe to name the program, so one miss keeps the known one; a second in a row
// means nobody.
func (g *proxyGuard) refresh(server net.Destination, answer *proxyAnswer) {
	defer g.refreshes.Done()
	program, found := g.serves(server)
	g.mu.Lock()
	answer.missed = !found && answer.found && !answer.missed
	if !answer.missed {
		answer.program, answer.found = program, found
	}
	answer.at, answer.refreshing = g.now(), false
	g.mu.Unlock()
}

// tell warns once per proxyOwnerFresh per proxy that its own connections skip the rule.
func (g *proxyGuard) tell(server net.Destination, pid int, name, path string, network net.Network) {
	g.mu.Lock()
	now := g.now()
	if last, ok := g.told[server]; ok && now.Sub(last) < proxyOwnerFresh {
		g.mu.Unlock()
		return
	}
	g.told[server] = now
	g.mu.Unlock()
	program := path
	if program == "" {
		program = name
	}
	errors.LogWarning(context.Background(), program, " (", server.NetAddr(), ") is the proxy this rule sends it to; the rule is skipped for it")
	if flightrecorder.Enabled() {
		flightrecorder.Record(flightrecorder.Event{Name: "process_rule_skipped", Code: "own_proxy", Values: map[string]int64{"network": int64(network), "pid": int64(pid)}})
	}
}

// routingSession returns the decision's session context under the contexts routing wraps it in.
func routingSession(ctx routing.Context) *routingsession.Context {
	for {
		switch c := ctx.(type) {
		case *routingsession.Context:
			return c
		case *dns.ResolvableContext:
			ctx = c.Context
		case nameOnlyContext:
			ctx = c.Context
		default:
			return nil
		}
	}
}

// proxyServerProgram finds the program that serves a loopback TCP server: it connects and asks the
// process finder for the owner of the connection's other end, the socket the server accepted. A
// socket still in the server's accept queue has no owner yet on some systems (Linux lists it
// without an inode), so the finder is asked again for up to settle.
func proxyServerProgram(server net.Destination, dial, settle time.Duration) (proxyProgram, bool) {
	if !server.Address.Family().IsIP() {
		return proxyProgram{}, false
	}
	conn, err := gonet.DialTimeout("tcp", server.NetAddr(), dial)
	if err != nil {
		return proxyProgram{}, false
	}
	defer conn.Close()
	local, ok := conn.LocalAddr().(*gonet.TCPAddr)
	if !ok {
		return proxyProgram{}, false
	}
	serverIP, ourIP := server.Address.IP().String(), local.IP.String()
	deadline := time.Now().Add(settle)
	for {
		pid, name, path, err := lookupProcess("tcp", serverIP, uint16(server.Port), ourIP, uint16(local.Port))
		if err == nil && pid > 0 {
			return proxyProgram{pid: pid, name: name, path: path}, true
		}
		left := time.Until(deadline)
		if left <= 0 {
			return proxyProgram{}, false
		}
		time.Sleep(min(left, settle/4))
	}
}
