package router

import (
	"context"
	gonet "net"
	"runtime"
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
	// How long the program found serving a proxy's port is kept, and how long "nobody" is.
	// The user is told once per proxyOwnerFresh per proxy.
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
// same process, or the same executable in another (a proxy that forks workers). Android's finder
// names apps by UID, without a path.
func (p proxyProgram) runs(pid int, path string) bool {
	if pid > 0 && pid == p.pid {
		return true
	}
	return path != "" && p.path != "" && normalPath(path, runtime.GOOS) == normalPath(p.path, runtime.GOOS)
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
}

// proxyAnswer is one probe's answer; done closes once it is in.
type proxyAnswer struct {
	done    chan struct{}
	program proxyProgram
	found   bool
	at      time.Time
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

// skipper is the skip function of a process rule to the outbound tag.
func (g *proxyGuard) skipper(tag string) func(routing.Context) bool {
	return func(ctx routing.Context) bool { return g.skips(tag, ctx) }
}

// skips reports whether a process rule to tag, which matched ctx, is skipped for it: its outbound is
// a loopback proxy, and the program that serves that proxy owns the connection. It reads the owner
// the rule's process condition looked up for this decision.
func (g *proxyGuard) skips(tag string, ctx routing.Context) bool {
	server, ok := g.loopbackProxy(tag)
	if !ok {
		return false
	}
	decision := routingSession(ctx)
	if decision == nil {
		return false
	}
	pid, name, path, err, looked := decision.LookedUpProcess()
	if !looked || err != nil || pid <= 0 && path == "" {
		return false
	}
	program, found := g.server(server)
	if !found || !program.runs(pid, path) {
		return false
	}
	g.tell(server, pid, name, path, ctx.GetNetwork())
	return true
}

// loopbackProxy returns the server of the outbound tag when it is a SOCKS or HTTP proxy on this
// device. Outbounds come and go with a reload, so it is asked at each decision.
func (g *proxyGuard) loopbackProxy(tag string) (net.Destination, bool) {
	handler, ok := g.ohm.GetHandler(tag).(loopbackServer)
	if !ok {
		return net.Destination{}, false
	}
	return handler.LoopbackServer()
}

// server returns who serves server. Decisions that ask while a probe of it runs wait for that
// probe; the lock is never held during one, so decisions for other proxies do not wait.
func (g *proxyGuard) server(server net.Destination) (proxyProgram, bool) {
	g.mu.Lock()
	if answer := g.answers[server]; answer != nil {
		select {
		case <-answer.done:
			fresh := proxyNoOwnerFresh
			if answer.found {
				fresh = proxyOwnerFresh
			}
			if g.now().Sub(answer.at) < fresh {
				g.mu.Unlock()
				return answer.program, answer.found
			}
		default:
			g.mu.Unlock()
			<-answer.done
			return answer.program, answer.found
		}
	}
	answer := &proxyAnswer{done: make(chan struct{})}
	g.answers[server] = answer
	g.mu.Unlock()
	defer close(answer.done)
	answer.program, answer.found = g.serves(server)
	answer.at = g.now()
	return answer.program, answer.found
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
