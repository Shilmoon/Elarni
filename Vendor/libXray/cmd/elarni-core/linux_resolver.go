package main

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// This file is the part of the Linux tunnel's DNS handling that needs no Linux: what
// systemd-resolved says about itself, the resolvers a lookup of the tunnel's own goes to, and the
// links of other VPNs. It has no build tag, so its tests run on every platform.

// linuxDNS is how the DNS redirect treats systemd-resolved and the links of other VPNs.
type linuxDNS struct {
	// throughResolved: systemd-resolved runs here and asks plainly (linuxResolvedPlain). A lookup
	// to its stub reaches it, so it sends a name of another VPN to that VPN's resolver, and its
	// own lookups to the resolvers of the physical network are redirected like any program's.
	// Otherwise it is as before: lookups to the stub are redirected and its own are let through.
	throughResolved bool
	// others are the tunnel devices of other VPNs (linuxOtherVPNLinks); the worker follows them.
	others []string
}

// linuxDNSLine is the log line that says which lookups the tunnel leaves alone.
func linuxDNSLine(dns linuxDNS) string {
	line := "DNS: lookups to systemd-resolved are redirected to the tunnel"
	if dns.throughResolved {
		line = "DNS: systemd-resolved answers and asks through the tunnel"
	}
	if len(dns.others) == 0 {
		return line + "; no other VPN's device"
	}
	return line + "; lookups through " + strings.Join(dns.others, ", ") + " are left to that VPN"
}

// resolvedIsPlain reads the output of "resolvectl dnssec" and "resolvectl dnsovertls". It is true
// when systemd-resolved answers for itself, neither insists on DNSSEC validation on any link nor
// uses DNS over TLS on any: its lookups are then plain ones to port 53 that the tunnel's DNS can
// answer in place of the resolver they were sent to. With strict validation it would refuse those
// answers, and DNS over TLS would leave past the redirect.
func resolvedIsPlain(dnssec, overTLS string) bool {
	validation, ok := resolvedSettings(dnssec)
	if !ok {
		return false
	}
	encryption, ok := resolvedSettings(overTLS)
	if !ok {
		return false
	}
	for _, value := range validation {
		if value != "no" && value != "allow-downgrade" {
			return false
		}
	}
	for _, value := range encryption {
		if value != "no" {
			return false
		}
	}
	return true
}

// resolvedSettings are the values of the lines "Global: value" and "Link 2 (eth0): value".
func resolvedSettings(output string) (values []string, ok bool) {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		at := strings.LastIndex(line, ": ")
		if at < 0 || !strings.HasPrefix(line, "Global") && !strings.HasPrefix(line, "Link ") {
			return nil, false
		}
		ok = ok || strings.HasPrefix(line, "Global")
		values = append(values, line[at+2:])
	}
	return values, ok
}

// resolvedStub says whether a resolver address from /etc/resolv.conf is systemd-resolved's.
func resolvedStub(address string) bool {
	return address == "127.0.0.53:53" || address == "127.0.0.54:53"
}

// resolvedScope is one of the scopes systemd-resolved sends a lookup to: the global one or a
// link's, with the resolvers it asks there and the names it sends there.
type resolvedScope struct {
	link    string // "" for the global scope
	servers []netip.AddrPort
	// domains are its search and routing domains in lower case, without "~" and the final dot;
	// "" is "~.", the domain every name is under.
	domains []string
	// defaultRoute: it takes a lookup that is under no scope's domain.
	defaultRoute bool
}

// resolvedEntries are the lines "Global: a b" and "Link 2 (eth0): a b" of a resolvectl answer,
// by link name, "" for the global one. Other lines are passed over: "resolvectl default-route"
// prints the global scope's status in their place.
func resolvedEntries(output string) (entries map[string][]string, ok bool) {
	entries = map[string][]string{}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if rest, global := strings.CutPrefix(line, "Global:"); global {
			entries[""] = strings.Fields(rest)
			continue
		}
		rest, link := strings.CutPrefix(line, "Link ")
		if !link {
			continue
		}
		// A link's name has no white space, so the first "): " ends it.
		open, end := strings.Index(rest, "("), strings.Index(rest+" ", "): ")
		if open < 0 || end < open {
			continue
		}
		entries[rest[open+1:end]] = strings.Fields(rest[min(end+3, len(rest)):])
		ok = true
	}
	return entries, ok
}

// resolvedServer reads a resolver as systemd-resolved prints it: "192.168.1.1", "fe80::1%2",
// "10.8.0.1:5353#name", "[2001:db8::53]:53". A loopback one is another local resolver, which
// would ask through the redirect like the stub.
func resolvedServer(text string) (netip.AddrPort, bool) {
	text, _, _ = strings.Cut(text, "#")
	host, zone, _ := strings.Cut(text, "%")
	port := "53"
	if bracketed, found := strings.CutPrefix(host, "["); found {
		var rest string
		if host, rest, found = strings.Cut(bracketed, "]"); !found {
			return netip.AddrPort{}, false
		}
		if rest != "" {
			port = strings.TrimPrefix(rest, ":")
		}
	} else if strings.Count(host, ":") == 1 {
		host, port, _ = strings.Cut(host, ":")
	}
	address, err := netip.ParseAddr(host)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || number == 0 || address.IsLoopback() || address.IsUnspecified() {
		return netip.AddrPort{}, false
	}
	if zone != "" && address.IsLinkLocalUnicast() {
		address = address.WithZone(zone)
	}
	return netip.AddrPortFrom(address, uint16(number)), true
}

// resolvedScopes reads the answers of "resolvectl dns", "resolvectl domain" and
// "resolvectl default-route": the scopes that have a resolver, in the order of their links'
// names. Without all three answers there is no saying where a lookup belongs.
func resolvedScopes(dns, domains, defaultRoutes string) ([]resolvedScope, bool) {
	servers, ok := resolvedEntries(dns)
	names, okNames := resolvedEntries(domains)
	routes, okRoutes := resolvedEntries(defaultRoutes)
	if !ok || !okNames || !okRoutes {
		return nil, false
	}
	var scopes []resolvedScope
	for _, link := range slices.Sorted(maps.Keys(servers)) {
		// The global scope takes any lookup; a link says for itself.
		scope := resolvedScope{link: link, defaultRoute: link == "" || slices.Equal(routes[link], []string{"yes"})}
		for _, text := range servers[link] {
			if server, valid := resolvedServer(text); valid && !slices.Contains(scope.servers, server) {
				scope.servers = append(scope.servers, server)
			}
		}
		if len(scope.servers) == 0 {
			continue
		}
		for _, domain := range names[link] {
			scope.domains = append(scope.domains, strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(domain, "~"), ".")))
		}
		scopes = append(scopes, scope)
	}
	return scopes, true
}

// One lookup asks this many resolvers at most.
const maxUplinkResolvers = 6

// resolvedServersFor are the resolvers systemd-resolved sends a lookup of this name to: those of
// the scopes with the longest domain the name is under or, when it is under none, of the scopes
// that take a lookup by default. The name of the tunnel's server so stays with the resolvers of
// the network, and the name of a company host with that company's.
func resolvedServersFor(scopes []resolvedScope, name string) []netip.AddrPort {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	best, chosen := -1, []resolvedScope(nil)
	for _, scope := range scopes {
		match := -1
		for _, domain := range scope.domains {
			if domain == "" {
				match = max(match, 0)
			} else if name == domain || strings.HasSuffix(name, "."+domain) {
				match = max(match, strings.Count(domain, ".")+1)
			}
		}
		if match > best {
			best, chosen = match, nil
		}
		if match == best && match >= 0 {
			chosen = append(chosen, scope)
		}
	}
	if best < 0 {
		for _, scope := range scopes {
			if scope.defaultRoute {
				chosen = append(chosen, scope)
			}
		}
	}
	var servers []netip.AddrPort
	for _, scope := range chosen {
		for _, server := range scope.servers {
			if len(servers) < maxUplinkResolvers && !slices.Contains(servers, server) {
				servers = append(servers, server)
			}
		}
	}
	return servers
}

// systemd-resolved's scopes are read again after this long: a lookup that finds no kept answer
// is rare, and a network that changed has other resolvers.
const resolvedRoutesFor = 2 * time.Second

// resolvedRoutes keeps what systemd-resolved said last about its scopes.
type resolvedRoutes struct {
	read   func() ([]resolvedScope, bool)
	mutex  sync.Mutex
	at     time.Time
	scopes []resolvedScope
}

func (r *resolvedRoutes) servers(name string, now time.Time) []netip.AddrPort {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	if r.at.IsZero() || now.Sub(r.at) >= resolvedRoutesFor {
		// An answer that cannot be read leaves no scope: the lookup goes to the stub.
		scopes, known := r.read()
		if !known {
			scopes = nil
		}
		r.scopes, r.at = scopes, now
	}
	return resolvedServersFor(r.scopes, name)
}

// questionName is the name a DNS question asks for, in lower case and without the final dot.
func questionName(message []byte) (string, bool) {
	var parser dnsmessage.Parser
	if _, err := parser.Start(message); err != nil {
		return "", false
	}
	question, err := parser.Question()
	if err != nil {
		return "", false
	}
	return strings.ToLower(strings.TrimSuffix(question.Name.String(), ".")), true
}

// An answer is kept for as long as its records last, and no longer than this: systemd-resolved,
// which kept the answers before, is no longer in the way of these lookups.
const uplinkAnswerLongest = time.Minute

// A tunnel looks up its server and the servers it measures.
const maxUplinkAnswers = 64

type uplinkAnswer struct {
	reply []byte
	until time.Time
}

// keepFor is how long a reply may be given again: the shortest time to live of its records, and
// no time for a reply without records, with an error, cut short or not readable.
func keepFor(reply []byte) time.Duration {
	var parser dnsmessage.Parser
	header, err := parser.Start(reply)
	if err != nil || header.RCode != dnsmessage.RCodeSuccess || header.Truncated || parser.SkipAllQuestions() != nil {
		return 0
	}
	shortest := time.Duration(-1)
	for {
		record, err := parser.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil || parser.SkipAnswer() != nil {
			return 0
		}
		if ttl := time.Duration(record.TTL) * time.Second; shortest < 0 || ttl < shortest {
			shortest = ttl
		}
	}
	return min(max(shortest, 0), uplinkAnswerLongest)
}

// uplinkLookups is the tunnel's own resolver beside a systemd-resolved whose lookups the tunnel
// redirects (linuxDNS.throughResolved). Such a lookup finds the address of the server the tunnel
// connects to, so it cannot pass through the tunnel's DNS: asked through the stub, it would come
// back redirected. It goes to the resolvers systemd-resolved would ask for that name, with the
// tunnel's own mark like any lookup of this process, which the redirect lets through.
type uplinkLookups struct {
	// An opt-in network question must never fall back to the redirected stub
	// or reuse a previous network's records or routing domains.
	directScopes func(context.Context) ([]resolvedScope, bool)
	routes       resolvedRoutes
	dial         func(ctx context.Context, network, address string) (net.Conn, error)
	now          func() time.Time
	mutex        sync.Mutex
	answers      map[string]uplinkAnswer // by the question, without its ID
}

// Scoped questions always use the current routing domains. Only bootstrap
// queries may use an explicit non-stub nameserver from resolv.conf as-is.
func (l *uplinkLookups) dialer() func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if l.directScopes == nil && !resolvedStub(address) {
			return l.dial(ctx, network, address)
		}
		conn := &uplinkConn{lookups: l, ctx: ctx, network: network, stub: address, packets: strings.HasPrefix(network, "udp")}
		if conn.packets {
			return uplinkPacketConn{conn}, nil
		}
		return conn, nil
	}
}

func (l *uplinkLookups) kept(question string) []byte {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	answer, found := l.answers[question]
	if !found || !l.now().Before(answer.until) {
		return nil
	}
	return answer.reply
}

func (l *uplinkLookups) keep(question string, reply []byte) {
	lasts := keepFor(reply)
	if lasts <= 0 {
		return
	}
	l.mutex.Lock()
	defer l.mutex.Unlock()
	if l.answers == nil || len(l.answers) >= maxUplinkAnswers {
		l.answers = map[string]uplinkAnswer{}
	}
	l.answers[question] = uplinkAnswer{reply: append([]byte(nil), reply...), until: l.now().Add(lasts)}
}

// linuxLink is what the tunnel reads about a network link to tell another VPN's.
type linuxLink struct {
	name string
	kind string // as the netlink library names it: "tuntap", "wireguard", "device"
	up   bool
}

// An nftables set holds them; a machine has a handful.
const maxOtherVPNLinks = 32

// A name goes into an nftables script inside quotes. The kernel allows a link any character but
// "/" and white space, so one with another character is left out.
var linuxLinkName = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,15}$`)

// linuxOtherVPNLinks are the tunnel devices of other VPNs: WireGuard, a TUN or TAP device
// (OpenVPN, Tailscale, a company client), an IPsec interface. Whatever sends a lookup through
// one of them asks that VPN's own resolver, which only that VPN reaches. A PPP link is left out:
// it is also how a modem or a PPPoE line reaches the internet, where lookups belong in the tunnel.
func linuxOtherVPNLinks(links []linuxLink, own string) []string {
	var others []string
	for _, link := range links {
		switch link.kind {
		case "tuntap", "wireguard", "xfrm", "vti", "vti6":
		default:
			continue
		}
		if link.up && link.name != own && linuxLinkName.MatchString(link.name) && !slices.Contains(others, link.name) {
			others = append(others, link.name)
		}
	}
	slices.Sort(others)
	if len(others) > maxOtherVPNLinks {
		others = others[:maxOtherVPNLinks]
	}
	return others
}

// After the first resolver says it has no records for a name, the others get this long to say
// they have: far above a resolver's answer time, and short beside a connection that waits for it.
const uplinkGrace = 500 * time.Millisecond

// uplinkConn carries one question and one answer, which is how Go's resolver uses a connection.
// Where the question goes is known only when it is written: to every resolver of its name at
// once, as systemd-resolved would send it, so that a resolver that is down costs nothing while
// another has the answer. The answer is the first one with records, or else the first one
// without, once every resolver answered or uplinkGrace passed.
//
// Over TCP, where Go's resolver goes after a truncated answer, and for a name no resolver is
// known for, it is a plain connection: to the first resolver that accepts one, or to the stub.
type uplinkConn struct {
	lookups  *uplinkLookups
	ctx      context.Context // of the dial; the question is written right after it
	network  string
	stub     string
	packets  bool
	deadline time.Time
	plain    net.Conn    // the one connection of a lookup that is not sent to several resolvers
	conns    []net.Conn  // the resolvers that were asked
	replies  chan []byte // one from each resolver that was asked; nil for one that did not answer
	waiting  int
	question string // what the answer is kept under
	kept     []byte // the answer, when it was kept from an earlier lookup
}

func (c *uplinkConn) connect(address string) (net.Conn, error) {
	conn, err := c.lookups.dial(c.ctx, c.network, address)
	if err == nil && !c.deadline.IsZero() {
		conn.SetDeadline(c.deadline)
	}
	return conn, err
}

func (c *uplinkConn) Write(query []byte) (int, error) {
	if c.plain != nil {
		return c.plain.Write(query)
	}
	if c.conns != nil || c.kept != nil {
		return 0, errors.New("a connection of the tunnel's resolver carries one question")
	}
	message := query
	if !c.packets {
		// Over TCP a question follows its two-byte length.
		message = query[min(2, len(query)):]
	}
	var resolvers []netip.AddrPort
	if name, ok := questionName(message); ok && c.lookups.directScopes != nil {
		if scopes, known := c.lookups.directScopes(c.ctx); known {
			resolvers = resolvedServersFor(scopes, name)
		}
	} else if ok {
		if c.packets {
			c.question = string(message[2:])
			if kept := c.lookups.kept(c.question); kept != nil {
				c.kept = append(append([]byte(nil), message[:2]...), kept[2:]...)
				return len(query), nil
			}
		}
		resolvers = c.lookups.routes.servers(name, c.lookups.now())
	}
	if len(resolvers) == 0 {
		if c.lookups.directScopes != nil {
			return 0, errors.New("no direct DNS scope")
		}
		// No resolver is asked on a guess: systemd-resolved answers, through the tunnel.
		conn, err := c.connect(c.stub)
		if err != nil {
			return 0, err
		}
		c.plain = conn
		return conn.Write(query)
	}
	err := errors.New("no resolver")
	for _, resolver := range resolvers {
		var conn net.Conn
		if conn, err = c.connect(resolver.String()); err != nil {
			continue
		}
		if !c.packets {
			c.plain = conn
			return conn.Write(query)
		}
		c.conns = append(c.conns, conn)
	}
	if len(c.conns) == 0 {
		return 0, err
	}
	c.replies = make(chan []byte, len(c.conns))
	asked := append([]byte(nil), query...)
	for _, conn := range c.conns {
		// A resolver this machine has no route to fails here and is not waited for.
		if _, err := conn.Write(query); err != nil {
			continue
		}
		c.waiting++
		go func() {
			reply := make([]byte, 4096)
			for {
				n, err := conn.Read(reply)
				if err != nil {
					c.replies <- nil
					return
				}
				// Anything else on this port is not the resolver's answer: it is not given to Go's
				// resolver, which would only read on, and never kept for the next lookup.
				if answersQuestion(asked, reply[:n]) {
					c.replies <- reply[:n]
					return
				}
			}
		}()
	}
	if c.waiting == 0 {
		return 0, errors.New("no resolver could be asked")
	}
	return len(query), nil
}

// answersQuestion says whether a packet is a reply to this question: the same ID, name, type and
// class, which is what Go's resolver checks of a reply.
func answersQuestion(query, reply []byte) bool {
	var asked, answered dnsmessage.Parser
	question, err := asked.Start(query)
	if err != nil {
		return false
	}
	answer, err := answered.Start(reply)
	if err != nil || !answer.Response || answer.ID != question.ID {
		return false
	}
	wanted, err := asked.Question()
	if err != nil {
		return false
	}
	got, err := answered.Question()
	return err == nil && got.Type == wanted.Type && got.Class == wanted.Class && strings.EqualFold(got.Name.String(), wanted.Name.String())
}

// hasRecords says whether a reply has what was asked for: no error and at least one record, or a
// truncated reply, which Go's resolver asks for again over TCP.
func hasRecords(reply []byte) bool {
	return len(reply) >= 12 && (reply[2]&0x02 != 0 || reply[3]&0x0f == 0 && (reply[6] != 0 || reply[7] != 0))
}

func (c *uplinkConn) Read(buffer []byte) (int, error) {
	if c.plain != nil {
		return c.plain.Read(buffer)
	}
	if c.kept != nil {
		kept := c.kept
		c.kept, c.conns = nil, []net.Conn{}
		return copy(buffer, kept), nil
	}
	var first []byte
	var grace <-chan time.Time
	for c.waiting > 0 {
		select {
		case reply := <-c.replies:
			c.waiting--
			if hasRecords(reply) {
				if c.lookups.directScopes == nil {
					c.lookups.keep(c.question, reply)
				}
				return copy(buffer, reply), nil
			}
			if first == nil && len(reply) > 0 {
				first = reply
				timer := time.NewTimer(uplinkGrace)
				defer timer.Stop()
				grace = timer.C
			}
		case <-grace:
			return copy(buffer, first), nil
		}
	}
	if first != nil {
		return copy(buffer, first), nil
	}
	// Every resolver's read ended at the deadline, the connection was closed, or nothing was asked.
	return 0, os.ErrDeadlineExceeded
}

func (c *uplinkConn) Close() error {
	if c.plain != nil {
		c.plain.Close()
	}
	for _, conn := range c.conns {
		conn.Close()
	}
	return nil
}

func (c *uplinkConn) each(set func(net.Conn) error) (err error) {
	if c.plain != nil {
		err = set(c.plain)
	}
	for _, conn := range c.conns {
		if failed := set(conn); failed != nil {
			err = failed
		}
	}
	return err
}

// Go's resolver sets the deadline before it writes the question, when no resolver is connected yet.
func (c *uplinkConn) SetDeadline(t time.Time) error {
	c.deadline = t
	return c.each(func(conn net.Conn) error { return conn.SetDeadline(t) })
}

func (c *uplinkConn) SetReadDeadline(t time.Time) error {
	return c.each(func(conn net.Conn) error { return conn.SetReadDeadline(t) })
}

func (c *uplinkConn) SetWriteDeadline(t time.Time) error {
	return c.each(func(conn net.Conn) error { return conn.SetWriteDeadline(t) })
}

// uplinkAddr stands for both ends while no resolver is connected.
type uplinkAddr struct{ network, address string }

func (a uplinkAddr) Network() string { return a.network }
func (a uplinkAddr) String() string  { return a.address }

func (c *uplinkConn) LocalAddr() net.Addr {
	if c.plain != nil {
		return c.plain.LocalAddr()
	}
	return uplinkAddr{c.network, ""}
}

func (c *uplinkConn) RemoteAddr() net.Addr {
	if c.plain != nil {
		return c.plain.RemoteAddr()
	}
	return uplinkAddr{c.network, c.stub}
}

// uplinkPacketConn is an uplinkConn over UDP: Go's resolver frames a lookup as a datagram only
// on a net.PacketConn, of which it calls neither method.
type uplinkPacketConn struct{ *uplinkConn }

func (c uplinkPacketConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	n, err := c.Read(buffer)
	return n, c.RemoteAddr(), err
}

func (c uplinkPacketConn) WriteTo(query []byte, _ net.Addr) (int, error) { return c.Write(query) }
