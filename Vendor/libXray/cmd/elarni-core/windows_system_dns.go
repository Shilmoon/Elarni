package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	features_dns "github.com/xtls/xray-core/app/dns/types"
	"golang.org/x/net/dns/dnsmessage"
)

// Elarni: System DNS in the Windows VPN worker. The core hands it only the names the profile lists
// for System DNS and asks the profile's name servers for every other name. The worker asks for a
// listed name on the physical network P its default route leaves by, never through the tunnel:
//
//   - When every encrypted DNS setting Windows has shows that Windows itself would send P's DNS in
//     plaintext, P's own servers over the worker's sockets bound to the physical network. The DNS
//     guard lets the worker's own sockets out, but not the DNS Client service's (measured: a
//     DnsQueryRaw over plaintext times out under the guard).
//   - Otherwise Windows' own resolver, DnsQueryRaw pinned to P, which applies Windows' DoH and DoT
//     settings and its name rules (NRPT) in the DNS Client service. A name under a name rule always
//     goes this way: the rule, not P's servers, decides where Windows sends it. The guard keeps the
//     service's encrypted connections in the tunnel and lets them out only while such a question is
//     asked (tunnelDNSGuard).
//   - With protected routes (Block traffic without VPN, Include all networks, Enforce routes) the
//     guard also blocks the DNS Client service's encrypted connections to them outside the tunnel,
//     so an encrypted network whose servers all lie in them has no System DNS then; a question lets
//     nothing out to them.
//
// A name System DNS does not answer goes on to the profile's name servers in the core: no other
// resolver, and never P's servers in plaintext when Windows would have encrypted.
// The decisions have no build tag, so their tests run on every platform; system_dns_windows.go
// reads the settings and calls DnsQueryRaw.

// Why System DNS is unavailable on the Windows VPN; the app shows it (vpnReply.SystemDNS).
const (
	systemDNSNoNetwork          = "no_network"          // no physical default route, or no DNS servers on it
	systemDNSEncryptedProtected = "encrypted_protected" // Windows encrypts P's DNS and the guard blocks every server of it off the tunnel
	systemDNSEncryptedNoNative  = "encrypted_no_native" // Windows encrypts P's DNS and has no DnsQueryRaw
)

var (
	errSystemDNSChanged     = errors.New("windows system dns: the network or its DNS settings changed")
	errSystemDNSUnavailable = errors.New("windows system dns: unavailable")
	errSystemDNSStopped     = errors.New("windows system dns: stopped")
)

// windowsDNSFacts is what the worker read of P and of Windows' DNS settings.
type windowsDNSFacts struct {
	index   uint32       // P, the physical interface of the default route; 0 when there is none
	adapter string       // P's lasting name (its GUID): an index may come to name another adapter
	servers []netip.Addr // P's own DNS servers
	// unread is set when a setting could not be read or had a value this code does not know: the
	// settings then count as encrypted.
	unread bool
	// DoHPolicy of the DNS Client policy: 0 not set, 1 prohibit, 2 allow, 3 require encryption.
	policy uint32
	// Servers Windows has an encryption entry for (a DoH template or a DoT host), whatever its flags.
	encryptedServers []netip.Addr
	// P has an encrypted DNS setting of its own: DoH or DoT server properties, DDR, or any other
	// value under its interface's DNS Client parameters.
	interfaceEncryption bool
	// Windows may find an encrypted resolver for a plaintext server: DDR or DNR turned on, or Zero
	// Trust DNS configured.
	discovery bool
	rules     []string // the namespaces of the name rules (NRPT)
	native    bool     // DnsQueryRaw is there
	// The protected routes: the guard blocks every connection off the tunnel to them.
	protected []netip.Prefix
	path      uint64 // the socket path's generation when the facts were read
}

// plaintext reports whether Windows itself would send P's DNS in plaintext: only when every
// setting was read and none can encrypt it.
func (f windowsDNSFacts) plaintext() bool {
	if f.unread || f.policy > 2 || f.interfaceEncryption || f.discovery || len(f.servers) == 0 {
		return false
	}
	for _, server := range f.servers {
		if slices.Contains(f.encryptedServers, server.WithZone("")) {
			return false
		}
	}
	return true
}

type windowsDNSRoute int

const (
	routeNone    windowsDNSRoute = iota
	routeServers                 // P's own servers over the worker's sockets
	routeNative                  // DnsQueryRaw pinned to P
)

func (r windowsDNSRoute) String() string {
	return [...]string{"none", "servers", "native"}[r]
}

// route is how name is asked, or why it is not.
func (f windowsDNSFacts) route(name string) (windowsDNSRoute, string) {
	if f.index == 0 || len(f.servers) == 0 {
		return routeNone, systemDNSNoNetwork
	}
	if f.plaintext() && !nameRuleCovers(f.rules, name) {
		return routeServers, ""
	}
	if f.serversProtected() {
		return routeNone, systemDNSEncryptedProtected
	}
	if !f.native {
		return routeNone, systemDNSEncryptedNoNative
	}
	return routeNative, ""
}

// serversProtected reports whether every one of P's servers lies in a protected route, so the guard
// blocks the DNS Client service's connections to each of them.
func (f windowsDNSFacts) serversProtected() bool {
	if len(f.protected) == 0 {
		return false
	}
	for _, server := range f.servers {
		server = server.WithZone("")
		if !slices.ContainsFunc(f.protected, func(prefix netip.Prefix) bool { return prefix.Contains(server) }) {
			return false
		}
	}
	return true
}

// signature changes with every fact read: another network (a new path generation, also on the same
// adapter with the same servers) or another setting gets a resolver of its own, without the answers
// the previous one keeps.
func (f windowsDNSFacts) signature() string {
	return fmt.Sprintf("%d|%q|%v|%v|%d|%v|%v|%v|%q|%v|%v|%d", f.index, f.adapter, f.servers, f.unread, f.policy, f.encryptedServers,
		f.interfaceEncryption, f.discovery, f.rules, f.native, f.protected, f.path)
}

// nameRuleCovers reports whether a name rule may decide where Windows sends domain. It is wider
// than Windows' own matching (an exact name also covers the names below it, and a namespace it
// does not understand covers every name): a wider match only ever sends a name to Windows' own
// resolver.
func nameRuleCovers(rules []string, domain string) bool {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	for _, rule := range rules {
		rule = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rule), "."))
		suffix := strings.TrimPrefix(rule, ".")
		switch {
		case suffix == "" || strings.ContainsAny(suffix, "*?"):
			return true
		case domain == suffix || strings.HasSuffix(domain, "."+suffix):
			return true
		}
	}
	return false
}

// windowsSystemDNS keeps one System DNS resolver registered for the current facts. Nothing tells
// the worker that P's DNS settings changed: a question for P's servers in plaintext reads them again
// first, one for Windows' own resolver when they are older than ttl, and a change registers a new
// resolver, so the core drops what the replaced one still answers.
type windowsSystemDNS struct {
	read func() windowsDNSFacts
	// native asks Windows' own resolver on the interface index, the adapter with that GUID.
	native func(ctx context.Context, query []byte, index uint32, adapter string) ([]byte, error)
	// servers asks P's servers over sockets bound to P; check is asked before each socket is used.
	servers  func(index uint32, servers []netip.Addr, check func() error) (resolver features_dns.SystemResolver, closeResolver func(), err error)
	register func(features_dns.SystemResolver) (remove func())
	now      func() time.Time
	ttl      time.Duration

	mu      sync.Mutex
	readAt  time.Time
	current *windowsDNSConfig
	stopped bool
}

// windowsDNSConfig is the resolver registered for one set of facts.
type windowsDNSConfig struct {
	owner        *windowsSystemDNS
	facts        windowsDNSFacts
	signature    string
	servers      features_dns.SystemResolver
	closeServers func()
	remove       func()
}

// start reads the facts and registers the resolver; stop takes it off.
func (s *windowsSystemDNS) start() (stop func()) {
	s.mu.Lock()
	s.replaceLocked(s.read())
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.stopped = true
		if s.current != nil {
			s.current.close()
			s.current = nil
		}
	}
}

// replaceLocked registers a resolver for facts in place of the current one.
func (s *windowsSystemDNS) replaceLocked(facts windowsDNSFacts) {
	s.readAt = s.now()
	next := &windowsDNSConfig{owner: s, facts: facts, signature: facts.signature()}
	if facts.plaintext() && facts.index != 0 {
		resolver, closeResolver, err := s.servers(facts.index, facts.servers, next.stillRead)
		if err == nil {
			next.servers, next.closeServers = resolver, closeResolver
		}
	}
	next.remove = s.register(next)
	if s.current != nil {
		s.current.close()
	}
	s.current = next
}

// stillRead fails unless the facts read now are those this resolver was registered for. It is asked
// before each plaintext socket: a question opens more than one (the next server, TCP for an answer
// cut short), and none goes out once encryption was turned on or P became another network. A change
// replaces the resolver here and now, which ends what the replaced one still asks: an answer an
// earlier socket would yet bring is not given.
func (c *windowsDNSConfig) stillRead() error {
	s := c.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked(0)
	if s.stopped || s.current != c {
		return errSystemDNSChanged
	}
	return nil
}

func (c *windowsDNSConfig) close() {
	c.remove()
	if c.closeServers != nil {
		c.closeServers()
	}
}

// refresh reads the facts again now (a path change) and replaces the resolver when they changed.
func (s *windowsSystemDNS) refresh() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked(0)
}

func (s *windowsSystemDNS) refreshLocked(maxAge time.Duration) {
	if s.stopped || s.current == nil || s.now().Sub(s.readAt) < maxAge && maxAge > 0 {
		return
	}
	facts := s.read()
	s.readAt = s.now()
	if facts.signature() != s.current.signature {
		s.replaceLocked(facts)
	}
}

// unavailable is why System DNS is unavailable for a name without a name rule, "" when it is
// available, read again when the facts are older than maxAge (0 reads them now).
func (s *windowsSystemDNS) unavailable(maxAge time.Duration) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked(maxAge)
	if s.current == nil {
		return systemDNSNoNetwork
	}
	_, reason := s.current.facts.route("")
	return reason
}

// Exchange asks for query as the facts this resolver was registered for say, unless they changed.
// Plaintext goes only on facts read for this question: encryption turned on a moment ago, or another
// network, replaces the resolver first.
func (c *windowsDNSConfig) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	s := c.owner
	name := queryName(query)
	route, _ := c.facts.route(name)
	maxAge := s.ttl
	if route == routeServers {
		maxAge = 0
	}
	s.mu.Lock()
	s.refreshLocked(maxAge)
	current, stopped := s.current, s.stopped
	s.mu.Unlock()
	if stopped {
		return nil, errSystemDNSStopped
	}
	if current != c {
		return nil, errSystemDNSChanged
	}
	if name == "" {
		return nil, errSystemDNSUnavailable
	}
	switch route {
	case routeServers:
		if c.servers == nil {
			return nil, errSystemDNSUnavailable
		}
		return c.servers.Exchange(ctx, query)
	case routeNative:
		return s.native(ctx, query, c.facts.index, c.facts.adapter)
	}
	return nil, errSystemDNSUnavailable
}

// queryName is the name query asks for; "" when it cannot be read, which no name rule but a
// catch-all one covers.
func queryName(query []byte) string {
	var parser dnsmessage.Parser
	if _, err := parser.Start(query); err != nil {
		return ""
	}
	question, err := parser.Question()
	if err != nil {
		return ""
	}
	return question.Name.String()
}
