package dns

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	gonet "net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/dns/fakedns"
	"github.com/xtls/xray-core/app/proxyman"
	proxyman_outbound "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"
)

// Elarni: an app's resolver keeps one connection to its DNS server for many queries, over minutes,
// and the tunnel may move to a server with other rules and another DNS in between (app/router/
// rule_sets.go). Each query is then answered as one sent on a new connection would be: by the
// DNS in use when it comes, by that rule set's settings of this outbound, and, when it is sent
// on to a resolver, by that rule set's way there.

// moved is the state a test's tunnel is in.
type moved struct {
	set  string
	move uint64
}

func (m *moved) RuleSet() string { return m.set }
func (m *moved) Move() uint64    { return m.move }

// tunnel is a router that holds two rule sets, each with its DNS.
type tunnel struct {
	mu      sync.Mutex
	inUse   *moved
	clients map[string]dns.Client
}

func newTunnel(own, other dns.Client) *tunnel {
	return &tunnel{inUse: &moved{move: 1}, clients: map[string]dns.Client{"": own, "other": other}}
}

func (t *tunnel) moveTo(set string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.inUse = &moved{set: set, move: t.inUse.move + 1}
}

func (t *tunnel) Pin(ctx context.Context) context.Context {
	if routing.PinnedFromContext(ctx) != nil {
		return ctx
	}
	return t.Repin(ctx)
}

func (t *tunnel) Moves() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.inUse.move
}

func (t *tunnel) Repin(ctx context.Context) context.Context {
	t.mu.Lock()
	defer t.mu.Unlock()
	return dns.ContextWithFlowClient(routing.ContextWithPinned(ctx, t.inUse), t.clients[t.inUse.set])
}

func address(ip string) staticClient { return staticClient{ips: []net.IP{net.ParseIP(ip)}} }

// resolverLink is the connection of an app's resolver to its DNS server, in the handler.
type resolverLink struct {
	t       *testing.T
	queries *pipe.Writer
	replies capturedWrites
}

// open starts a connection that entered while the tunnel was as it is now.
func open(t *testing.T, h *Handler, tunnel *tunnel, dialer *setDialer) *resolverLink {
	t.Helper()
	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	link := &resolverLink{t: t, queries: writer, replies: make(capturedWrites, 4)}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)}})
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "tun"})
	go h.Process(tunnel.Pin(ctx), &transport.Link{Reader: reader, Writer: link.replies}, dialer)
	t.Cleanup(func() { writer.Close() })
	return link
}

func (l *resolverLink) ask(qType dnsmessage.Type) {
	common.Must(l.queries.WriteMultiBuffer(buf.MergeBytes(nil, queryFor(qType, 0))))
}

func (l *resolverLink) reply() []byte {
	l.t.Helper()
	select {
	case mb := <-l.replies:
		defer buf.ReleaseMulti(mb)
		return []byte(mb.String())
	case <-time.After(5 * time.Second):
		l.t.Fatal("no reply")
		return nil
	}
}

func (l *resolverLink) answer() string {
	l.t.Helper()
	var msg dnsmessage.Message
	common.Must(msg.Unpack(l.reply()))
	if len(msg.Answers) != 1 {
		l.t.Fatalf("the answer has rcode %v and %d records", msg.RCode, len(msg.Answers))
	}
	a := msg.Answers[0].Body.(*dnsmessage.AResource).A
	return net.IP(a[:]).String()
}

func TestEachQueryOnOneConnectionAsksTheDNSInUseWhenItComes(t *testing.T) {
	tunnel := newTunnel(address("10.0.0.1"), address("192.0.2.1"))
	h := &Handler{client: staticClient{}, timeout: time.Minute, pinner: tunnel}
	link := open(t, h, tunnel, nil)
	link.ask(dnsmessage.TypeA)
	if got := link.answer(); got != "10.0.0.1" {
		t.Fatalf("under the tunnel's own rules the name was answered %s, their DNS gives 10.0.0.1", got)
	}
	tunnel.moveTo("other")
	link.ask(dnsmessage.TypeA)
	if got := link.answer(); got != "192.0.2.1" {
		t.Fatalf("after the move the same connection was answered %s, the DNS in use gives 192.0.2.1", got)
	}
}

// A lookup that failed while the server in use was failing is made once more after the traffic
// moved (RetryFailedLookup). The move may be to a server with another DNS: that one is asked.
func TestALookupMadeAgainAfterAMoveAsksTheDNSMovedTo(t *testing.T) {
	failing := staticClient{err: errors.New("returning nil for domain example.test").Base(errors.New("record not found"))}
	tunnel := newTunnel(failing, address("192.0.2.1"))
	defer OnFailedLookup(func(time.Time) bool {
		tunnel.moveTo("other")
		return true
	})()
	h := &Handler{client: staticClient{}, timeout: time.Minute, pinner: tunnel}
	link := open(t, h, tunnel, nil)
	link.ask(dnsmessage.TypeA)
	if got := link.answer(); got != "192.0.2.1" {
		t.Fatalf("the lookup made again was answered %s, the DNS moved to gives 192.0.2.1", got)
	}
}

// resolver is a name server on loopback that tells what it was sent and replies when told to.
type resolver struct {
	conn     *net.UDPConn
	received chan *net.UDPAddr
}

func newResolver(t *testing.T) *resolver {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	common.Must(err)
	t.Cleanup(func() { conn.Close() })
	r := &resolver{conn: conn, received: make(chan *net.UDPAddr, 4)}
	go func() {
		packet := make([]byte, 512)
		for {
			_, from, err := conn.ReadFromUDP(packet)
			if err != nil {
				return
			}
			r.received <- from
		}
	}()
	return r
}

func (r *resolver) destination() net.Destination {
	return net.DestinationFromAddr(r.conn.LocalAddr())
}

func endpoint(dest net.Destination) *net.Endpoint {
	return &net.Endpoint{Network: dest.Network, Address: net.NewIPOrDomain(dest.Address), Port: uint32(dest.Port)}
}

func (r *resolver) query(t *testing.T) *net.UDPAddr {
	t.Helper()
	select {
	case from := <-r.received:
		return from
	case <-time.After(5 * time.Second):
		t.Fatal("the resolver was sent no query")
		return nil
	}
}

func (r *resolver) silent(t *testing.T) {
	t.Helper()
	select {
	case <-r.received:
		t.Fatal("a resolver of the rule set that is not in use was sent a query")
	case <-time.After(100 * time.Millisecond):
	}
}

// setDialer dials what the handler asks for, and notes under which rule set each dial was made.
type setDialer struct {
	mu    sync.Mutex
	dials []string
}

func (d *setDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	state, _ := routing.PinnedFromContext(ctx).(routing.Pinned)
	d.mu.Lock()
	if state == nil {
		d.dials = append(d.dials, "not pinned")
	} else {
		d.dials = append(d.dials, state.RuleSet())
	}
	d.mu.Unlock()
	return net.DialUDP("udp", nil, &net.UDPAddr{IP: dest.Address.IP(), Port: int(dest.Port)})
}
func (*setDialer) DestIpAddress() net.IP                                 { return nil }
func (*setDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

func (d *setDialer) made() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.dials...)
}

// A query that is sent on, one of a type this outbound does not answer itself, goes to the
// resolver of the rule set in use when it comes, by that set's rules. The reply to one sent
// before the move still reaches the app.
func TestQueriesSentOnAfterAMoveGoToTheResolverOfTheRuleSetInUse(t *testing.T) {
	own, other := newResolver(t), newResolver(t)
	tunnel := newTunnel(staticClient{}, staticClient{})
	h := &Handler{
		client: staticClient{}, timeout: time.Minute, pinner: tunnel,
		rewriteServer: own.destination(), rules: []*DNSRule{{action: RuleAction_Direct}},
	}
	h.AddRuleSet("other", &Config{
		RewriteServer: endpoint(other.destination()), Rule: []*DNSRuleConfig{{Action: RuleAction_Direct}},
	})
	dialer := new(setDialer)
	link := open(t, h, tunnel, dialer)
	link.ask(dnsmessage.TypeTXT)
	before := own.query(t)
	tunnel.moveTo("other")
	link.ask(dnsmessage.TypeTXT)
	after := other.query(t)
	own.silent(t)
	if dials := dialer.made(); len(dials) != 2 || dials[0] != "" || dials[1] != "other" {
		t.Fatalf("the dials were made under %q, one under the tunnel's own rules and one under \"other\"", dials)
	}
	other.conn.WriteToUDP([]byte("from the resolver in use"), after)
	if got := string(link.reply()); got != "from the resolver in use" {
		t.Fatalf("the app got %q", got)
	}
	// The resolver asked before the move answers late.
	own.conn.WriteToUDP([]byte("from the resolver asked before"), before)
	if got := string(link.reply()); got != "from the resolver asked before" {
		t.Fatalf("the app got %q for the query it sent before the move", got)
	}
}

// What this outbound does with a query is the setting of the rule set in use: one tunnel sends
// the other types on, the other refuses them.
func TestTheSettingsOfTheRuleSetInUseDecideWhatIsSentOn(t *testing.T) {
	own, other := newResolver(t), newResolver(t)
	tunnel := newTunnel(staticClient{}, staticClient{})
	h := &Handler{
		client: staticClient{}, timeout: time.Minute, pinner: tunnel,
		rewriteServer: own.destination(), rules: []*DNSRule{{action: RuleAction_Direct}},
	}
	h.AddRuleSet("other", &Config{
		RewriteServer: endpoint(other.destination()),
		Rule:          []*DNSRuleConfig{{Action: RuleAction_Return, RCode: uint32(dnsmessage.RCodeRefused)}},
	})
	link := open(t, h, tunnel, new(setDialer))
	tunnel.moveTo("other")
	link.ask(dnsmessage.TypeTXT)
	var msg dnsmessage.Message
	common.Must(msg.Unpack(link.reply()))
	if msg.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("under the rule set that refuses other types the query got rcode %v", msg.RCode)
	}
	own.silent(t)
	other.silent(t)
	tunnel.moveTo("")
	link.ask(dnsmessage.TypeTXT)
	own.query(t)
}

func (l *resolverLink) addresses() int {
	l.t.Helper()
	var msg dnsmessage.Message
	common.Must(msg.Unpack(l.reply()))
	return len(msg.Answers)
}

// What the IPv6 check found speaks for the server that was in use (ipv6_check.go). After a move
// it said nothing of the new one for as long as the old result stood, 10 minutes for a server
// without IPv6: the apps were handed addresses the new server could only drop. A move has the
// new server checked at the first AAAA answer.
func TestAMoveHasTheNewServerCheckedForIPv6(t *testing.T) {
	var mu sync.Mutex
	server := "a"
	route := &fakeRoute{meets: withoutIPv6, via: func(string, net.Destination, string) string {
		mu.Lock()
		defer mu.Unlock()
		return server
	}}
	check := testIPv6Check(t, route)
	public := staticClient{ips: []net.IP{net.ParseIP("2a00:1450:4001::7")}}
	tunnel := newTunnel(public, public)
	h := &Handler{client: staticClient{}, timeout: time.Minute, pinner: tunnel, ipv6: check}
	common.Must(h.AddRuleSet("other", &Config{CheckIpv6: true}))
	link := open(t, h, tunnel, nil)

	link.ask(dnsmessage.TypeAAAA)
	if got := link.addresses(); got != 1 {
		t.Fatalf("the first answer, before the check ended, has %d addresses", got)
	}
	if state := settled(t, check, "tun"); state != ipv6Dead {
		t.Fatalf("IPv6 of the first server is %v, want %v", state, ipv6Dead)
	}
	link.ask(dnsmessage.TypeAAAA)
	if got := link.addresses(); got != 0 {
		t.Fatalf("with a server without IPv6 the answer has %d public addresses", got)
	}

	mu.Lock()
	server = "b"
	mu.Unlock()
	tunnel.moveTo("other")
	link.ask(dnsmessage.TypeAAAA)
	if got := link.addresses(); got != 1 {
		t.Fatalf("the first answer after the move, with nothing known of the new server, has %d addresses", got)
	}
	if state := settled(t, check, "tun"); state != ipv6Dead {
		t.Fatalf("IPv6 of the server moved to is %v, want %v", state, ipv6Dead)
	}
	link.ask(dnsmessage.TypeAAAA)
	if got := link.addresses(); got != 0 {
		t.Fatalf("the server moved to has no IPv6, and the answer has %d public addresses", got)
	}
	// Queries that came before the move and are answered late do not have it checked again.
	dials := route.dialed(testV6a)
	link.ask(dnsmessage.TypeAAAA)
	link.addresses()
	if again := route.dialed(testV6a); again != dials {
		t.Fatalf("a query under the same server started a check: %d dials, were %d", again, dials)
	}
}

// The settings of a rule set that could not be installed are taken back: the tunnel's own decide
// for it, and its name is free.
func TestTheSettingsOfARuleSetThatWasNotInstalledAreTakenBack(t *testing.T) {
	h := &Handler{rewriteServer: net.UDPDestination(net.LocalHostIP, 53)}
	other := &Config{RewriteServer: &net.Endpoint{Network: net.Network_UDP, Address: net.NewIPOrDomain(net.LocalHostIP), Port: 5353}}
	common.Must(h.AddRuleSet("other", other))
	under := routing.ContextWithPinned(context.Background(), &moved{set: "other", move: 2})
	if got := h.settingsOf(under).rewriteServer.Port; got != 5353 {
		t.Fatalf("under the rule set its settings send the queries on to the port %d", got)
	}
	h.RemoveRuleSet("other")
	if got := h.settingsOf(under).rewriteServer.Port; got != 53 {
		t.Fatalf("with its settings taken back the queries are sent on to the port %d, want the tunnel's own", got)
	}
	if err := h.AddRuleSet("other", other); err != nil {
		t.Fatalf("the name of the rule set is not free: %v", err)
	}
	h.RemoveRuleSet("missing")
}

type multiScopedClient struct {
	staticClient
	servers map[string]net.Destination
}

func (c multiScopedClient) ServerFor(domain string) (net.Destination, bool) {
	dest, ok := c.servers[domain]
	return dest, ok
}

type recordingPinnedDialer struct {
	mu     sync.Mutex
	pins   []any
	dests  []net.Destination
	target map[net.Destination]*net.UDPAddr
}

func (d *recordingPinnedDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	d.mu.Lock()
	d.pins = append(d.pins, routing.PinnedFromContext(ctx))
	d.dests = append(d.dests, dest)
	addr := d.target[dest]
	d.mu.Unlock()
	if addr == nil {
		return nil, errors.New("unexpected destination: ", dest)
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return nil, err
	}
	return stat.Connection(conn), nil
}

func (d *recordingPinnedDialer) DestIpAddress() net.IP                                     { return nil }
func (d *recordingPinnedDialer) SetOutboundGateway(_ context.Context, _ *session.Outbound) {}

// Elarni (2.5): scoped upstreams are keyed by both routing pin and server destination so a
// failover / rule-set move does not keep forwarding queries over a stale-pinned upstream even
// when both rule sets name the same scoped resolver.
func TestScopedUpstreamReDialsAfterMoveWithNewPin(t *testing.T) {
	defaultServer := newResolver(t)
	scopedServer := newResolver(t)
	scopedDest := scopedServer.destination()
	client := multiScopedClient{servers: map[string]net.Destination{"corp.test.": scopedDest}}
	tunnel := newTunnel(client, client)
	h := &Handler{
		client:  client,
		timeout: time.Minute,
		pinner:  tunnel,
		rules:   []*DNSRule{{action: RuleAction_Direct}},
	}
	dialer := &recordingPinnedDialer{
		target: map[net.Destination]*net.UDPAddr{
			defaultServer.destination(): defaultServer.conn.LocalAddr().(*net.UDPAddr),
			scopedDest:                  scopedServer.conn.LocalAddr().(*net.UDPAddr),
		},
	}

	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	replies := make(capturedWrites, 4)
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: defaultServer.destination()}})
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "tun"})
	done := make(chan error, 1)
	go func() { done <- h.Process(tunnel.Pin(ctx), &transport.Link{Reader: reader, Writer: replies}, dialer) }()
	t.Cleanup(func() {
		writer.Close()
		<-done
	})

	pin1 := tunnel.inUse
	common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, namedQuery(1, "corp.test.", dnsmessage.TypeTXT))))
	scopedServer.query(t)

	tunnel.moveTo("other")
	pin2 := tunnel.inUse
	common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, namedQuery(2, "corp.test.", dnsmessage.TypeTXT))))
	scopedServer.query(t)
	defaultServer.silent(t)

	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	if len(dialer.pins) != 2 {
		t.Fatalf("got %d scoped dials, want 2 (one per routing pin)", len(dialer.pins))
	}
	if dialer.pins[0] != any(pin1) || dialer.pins[1] != any(pin2) {
		t.Fatalf("scoped dials used pins %v, want [%v, %v]", dialer.pins, pin1, pin2)
	}
}

// Elarni (Astra P1): when a link queries more than maxScopedUpstreams distinct scoped resolvers,
// the pool evicts an older scoped upstream rather than returning nil and leaking the domain-specific
// query to the default resolver.
func TestScopedUpstreamPoolFullEvictsInsteadOfFallingBackToDefault(t *testing.T) {
	defaultServer := newResolver(t)
	const totalScoped = maxScopedUpstreams + 2
	scopedServers := make([]*resolver, totalScoped)
	serverByDomain := make(map[string]net.Destination, totalScoped)
	targets := map[net.Destination]*net.UDPAddr{
		defaultServer.destination(): defaultServer.conn.LocalAddr().(*net.UDPAddr),
	}
	domains := make([]string, totalScoped)
	for i := range totalScoped {
		r := newResolver(t)
		scopedServers[i] = r
		domain := string(rune('a'+i)) + ".corp.test."
		domains[i] = domain
		dest := r.destination()
		serverByDomain[domain] = dest
		targets[dest] = r.conn.LocalAddr().(*net.UDPAddr)
	}

	client := multiScopedClient{servers: serverByDomain}
	h := &Handler{
		client:  client,
		timeout: time.Minute,
		rules:   []*DNSRule{{action: RuleAction_Direct}},
	}
	dialer := &recordingPinnedDialer{target: targets}

	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	replies := make(capturedWrites, 8)
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: defaultServer.destination()}})
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "tun"})
	done := make(chan error, 1)
	go func() { done <- h.Process(ctx, &transport.Link{Reader: reader, Writer: replies}, dialer) }()
	t.Cleanup(func() {
		writer.Close()
		<-done
	})

	for i, domain := range domains {
		common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, namedQuery(uint16(i+1), domain, dnsmessage.TypeTXT))))
		scopedServers[i].query(t)
	}
	defaultServer.silent(t)
}

// Elarni: scopedUpstreams eviction prefers stale-pin entries and idle entries over active
// current-pin entries, and retires active evicted entries gracefully so in-flight answers drain.
func TestScopedUpstreamEvictionPrefersStalePinThenIdle(t *testing.T) {
	pool := &scopedUpstreams{}
	defer pool.closeAll()

	makeEntry := func(active bool) *scopedUpstream {
		u := &scopedUpstream{
			conn: &outboundConn{connReady: make(chan struct{}, 1)},
			send: make(chan scopedQuery, scopedSendQueueSize),
		}
		if active {
			u.pending = map[uint16]pendingQuery{1: {id: 1, expires: scopedNow().Add(scopedQueryTimeout)}}
		}
		return u
	}

	oldPin := &moved{set: "", move: 1}
	curPin := &moved{set: "other", move: 2}
	s1 := net.UDPDestination(net.ParseAddress("192.0.2.1"), 53)
	s2 := net.UDPDestination(net.ParseAddress("192.0.2.2"), 53)
	s3 := net.UDPDestination(net.ParseAddress("192.0.2.3"), 53)
	s4 := net.UDPDestination(net.ParseAddress("192.0.2.4"), 53)
	s5 := net.UDPDestination(net.ParseAddress("192.0.2.5"), 53)
	s6 := net.UDPDestination(net.ParseAddress("192.0.2.6"), 53)

	// Fill 4 slots: oldest is current-pin active, second is current-pin idle, third is stale-pin active, fourth is current-pin active.
	u1, _ := pool.get(scopedKey{pinned: curPin, server: s1}, func() *scopedUpstream { return makeEntry(true) })
	u2, _ := pool.get(scopedKey{pinned: curPin, server: s2}, func() *scopedUpstream { return makeEntry(false) })
	u3, _ := pool.get(scopedKey{pinned: oldPin, server: s3}, func() *scopedUpstream { return makeEntry(true) })
	u4, _ := pool.get(scopedKey{pinned: curPin, server: s4}, func() *scopedUpstream { return makeEntry(true) })

	// Adding a 5th entry for curPin must evict and retire u3 (stale pin), NOT u1 or u2.
	_, _ = pool.get(scopedKey{pinned: curPin, server: s5}, func() *scopedUpstream { return makeEntry(true) })
	u3.mu.Lock()
	u3Retired, u3Closed := u3.retired, u3.closed
	u3.mu.Unlock()
	if !u3Retired {
		t.Fatal("expected stale-pin entry u3 to be evicted/retired first")
	}
	if u3Closed {
		t.Fatal("active stale-pin entry u3 closed before its in-flight query drained")
	}
	if u1.retired || u2.retired || u4.retired {
		t.Fatal("evicted a current-pin entry while a stale-pin entry existed")
	}
	// Once u3's last in-flight answer completes, it closes immediately.
	u3.doneQuery(1)
	u3.mu.Lock()
	u3ClosedAfter := u3.closed
	u3.mu.Unlock()
	if !u3ClosedAfter {
		t.Fatal("retired entry u3 did not close once its last in-flight query completed")
	}

	// Now all 4 entries belong to curPin, with only u2 idle. Adding a 6th entry must evict and immediately close u2 (idle).
	_, _ = pool.get(scopedKey{pinned: curPin, server: s6}, func() *scopedUpstream { return makeEntry(true) })
	if !u2.closed {
		t.Fatal("expected idle current-pin entry u2 to close immediately on eviction")
	}
	if u1.retired || u4.retired {
		t.Fatal("evicted an active current-pin entry while an idle entry existed")
	}
}

// Elarni: evicting an active scoped upstream while 5 domains have answers in flight retires it
// gracefully so all 5 answers reach the client; dropped answers expire after scopedQueryTimeout,
// and retired upstreams with dropped answers close once scopedRetireTimeout elapses.
func TestScopedUpstreamEvictionDrainsInFlightAnswersAndExpiresDroppedQueries(t *testing.T) {
	// 1. Dropped UDP answer expiry restores idle()=true, and retired upstream closes on grace expiry.
	origNow, origQueryTimeout, origRetireTimeout := scopedNow, scopedQueryTimeout, scopedRetireTimeout
	t.Cleanup(func() {
		scopedNow = origNow
		scopedQueryTimeout = origQueryTimeout
		scopedRetireTimeout = origRetireTimeout
	})
	now := time.Unix(1_700_000_000, 0)
	var nowMu sync.Mutex
	scopedNow = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	scopedQueryTimeout = 500 * time.Millisecond
	scopedRetireTimeout = 40 * time.Millisecond

	u := &scopedUpstream{
		conn: &outboundConn{connReady: make(chan struct{}, 1)},
		send: make(chan scopedQuery, scopedSendQueueSize),
	}
	b := buf.New()
	b.WriteString("q")
	if !u.enqueue(scopedQuery{msg: b, id: 77}) {
		t.Fatal("enqueue on open upstream failed")
	}
	// Drain send channel as sendLoop would; answer is lost on the wire.
	gotQ := <-u.send
	gotQ.msg.Release()
	if u.idle() {
		t.Fatal("upstream with unanswered query reported idle before timeout")
	}
	nowMu.Lock()
	now = now.Add(scopedQueryTimeout)
	nowMu.Unlock()
	if !u.idle() {
		t.Fatal("upstream remained permanently busy after unanswered query expired")
	}
	// Re-enqueue and retire without delivering an answer: retire timer must bound its lifetime.
	b2 := buf.New()
	b2.WriteString("q2")
	if !u.enqueue(scopedQuery{msg: b2, id: 78}) {
		t.Fatal("second enqueue failed")
	}
	gotQ2 := <-u.send
	gotQ2.msg.Release()
	u.retire(scopedRetireTimeout)
	b3 := buf.New()
	defer b3.Release()
	if u.enqueue(scopedQuery{msg: b3, id: 79}) {
		t.Fatal("retired upstream accepted a new query")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		closed := u.closed
		u.mu.Unlock()
		if closed {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	u.mu.Lock()
	closedByTimer := u.closed
	u.mu.Unlock()
	if !closedByTimer {
		t.Fatal("retired upstream with dropped answer did not close after retire timeout")
	}

	// Restore real clock and generous retire timeout for the end-to-end 5-concurrent-query drain check.
	scopedNow = origNow
	scopedQueryTimeout = origQueryTimeout
	scopedRetireTimeout = 2 * time.Second

	const total = maxScopedUpstreams + 1
	defaultServer := newResolver(t)
	targets := map[net.Destination]*net.UDPAddr{
		defaultServer.destination(): defaultServer.conn.LocalAddr().(*net.UDPAddr),
	}
	serverByDomain := make(map[string]net.Destination, total)
	domains := make([]string, total)
	received := make([]chan struct{}, total)
	release := make(chan struct{})

	for i := range total {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		common.Must(err)
		t.Cleanup(func() { _ = conn.Close() })
		dest := net.DestinationFromAddr(conn.LocalAddr())
		domain := string(rune('a'+i)) + ".drain.test."
		domains[i] = domain
		serverByDomain[domain] = dest
		targets[dest] = conn.LocalAddr().(*net.UDPAddr)
		received[i] = make(chan struct{}, 1)
		idx := i
		go func() {
			packet := make([]byte, 512)
			n, from, err := conn.ReadFromUDP(packet)
			if err != nil {
				return
			}
			received[idx] <- struct{}{}
			// Hold all replies until every server (including the 5th that evicts the 1st) has received its query.
			<-release
			var parser dnsmessage.Parser
			hdr, err := parser.Start(packet[:n])
			if err != nil {
				return
			}
			q, err := parser.Question()
			if err != nil {
				return
			}
			builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{
				ID:                 hdr.ID,
				Response:           true,
				RecursionAvailable: true,
			})
			_ = builder.StartQuestions()
			_ = builder.Question(q)
			_ = builder.StartAnswers()
			_ = builder.TXTResource(
				dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
				dnsmessage.TXTResource{TXT: []string{domain}},
			)
			if resp, err := builder.Finish(); err == nil {
				_, _ = conn.WriteToUDP(resp, from)
			}
		}()
	}

	h := &Handler{
		client:  multiScopedClient{servers: serverByDomain},
		timeout: time.Minute,
		rules:   []*DNSRule{{action: RuleAction_Direct}},
	}
	dialer := &recordingPinnedDialer{target: targets}
	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	replies := make(capturedWrites, total*2)
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: defaultServer.destination()}})
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "tun"})
	done := make(chan error, 1)
	go func() { done <- h.Process(ctx, &transport.Link{Reader: reader, Writer: replies}, dialer) }()
	t.Cleanup(func() {
		writer.Close()
		<-done
	})

	// Send 5 queries in order; wait for each server to receive its query before releasing any reply,
	// forcing the 5th query to evict the active 1st upstream while its query is still in flight.
	for i, domain := range domains {
		common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, namedQuery(uint16(100+i), domain, dnsmessage.TypeTXT))))
		select {
		case <-received[i]:
		case <-time.After(5 * time.Second):
			t.Fatalf("scoped server %d did not receive query", i)
		}
	}
	close(release)

	gotIDs := map[uint16]bool{}
	for range total {
		select {
		case mb := <-replies:
			raw := []byte(mb.String())
			buf.ReleaseMulti(mb)
			if len(raw) < 2 {
				t.Fatalf("short DNS reply: %d bytes", len(raw))
			}
			gotIDs[binary.BigEndian.Uint16(raw[:2])] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("lost in-flight answer on eviction: received %d/%d (%v)", len(gotIDs), total, gotIDs)
		}
	}
	for i := range total {
		if !gotIDs[uint16(100+i)] {
			t.Fatalf("missing answer for query id %d (got %v)", 100+i, gotIDs)
		}
	}
	defaultServer.silent(t)
}

// f5ProxyStubHandler is a minimal outbound.Handler for router + proxy/dns F5 tests.
type f5ProxyStubHandler struct{ tag string }

func (h f5ProxyStubHandler) Tag() string                             { return h.tag }
func (f5ProxyStubHandler) Dispatch(context.Context, *transport.Link) {}
func (f5ProxyStubHandler) SenderSettings() *serial.TypedMessage      { return nil }
func (f5ProxyStubHandler) ProxySettings() *serial.TypedMessage       { return nil }
func (f5ProxyStubHandler) Start() error                              { return nil }
func (f5ProxyStubHandler) Close() error                              { return nil }

type f5ProxyStubManager struct {
	handlers map[string]outbound.Handler
	def      outbound.Handler
}

func (*f5ProxyStubManager) Type() interface{}                                    { return outbound.ManagerType() }
func (*f5ProxyStubManager) Start() error                                         { return nil }
func (*f5ProxyStubManager) Close() error                                         { return nil }
func (m *f5ProxyStubManager) GetHandler(tag string) outbound.Handler             { return m.handlers[tag] }
func (m *f5ProxyStubManager) GetDefaultHandler() outbound.Handler                { return m.def }
func (m *f5ProxyStubManager) AddHandler(context.Context, outbound.Handler) error { return nil }
func (m *f5ProxyStubManager) RemoveHandler(context.Context, string) error        { return nil }
func (m *f5ProxyStubManager) ListHandlers(context.Context) []outbound.Handler {
	out := make([]outbound.Handler, 0, len(m.handlers))
	for _, h := range m.handlers {
		out = append(out, h)
	}
	return out
}

// f5ProxyDoHDispatcher serves h2c DoH and plain UDP DNS queries per exit tag, returning distinct
// A, AAAA, NXDOMAIN, and CNAME+A answers per exit and tracking dials and open links.
type f5ProxyDoHDispatcher struct {
	mu        sync.Mutex
	dials     map[string]int
	queries   map[string]int
	open      atomic.Int64
	routeExit func(context.Context) string
}

func newF5ProxyDoHDispatcher() *f5ProxyDoHDispatcher {
	return &f5ProxyDoHDispatcher{
		dials:   make(map[string]int),
		queries: make(map[string]int),
	}
}

func (*f5ProxyDoHDispatcher) Type() interface{} { return routing.DispatcherType() }
func (*f5ProxyDoHDispatcher) Start() error      { return nil }
func (*f5ProxyDoHDispatcher) Close() error      { return nil }
func (*f5ProxyDoHDispatcher) DispatchLink(context.Context, net.Destination, *transport.Link) error {
	return nil
}

func (d *f5ProxyDoHDispatcher) exitOf(ctx context.Context) string {
	if forced := session.GetForcedOutboundTagFromContext(ctx); forced != "" {
		return forced
	}
	if d.routeExit != nil {
		if tag := d.routeExit(ctx); tag != "" {
			return tag
		}
	}
	if set, bound := routing.RuleSetFromContext(ctx); bound && set != "" {
		return "exit-" + set
	}
	return "exit-default"
}

func (d *f5ProxyDoHDispatcher) dialCount(exit string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.dials[exit]
}

func (d *f5ProxyDoHDispatcher) queryCount(exit string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.queries[exit]
}

func f5AnswerPacket(exit string, query []byte) []byte {
	var msg dnsmessage.Message
	if msg.Unpack(query) != nil || len(msg.Questions) != 1 {
		return nil
	}
	q := msg.Questions[0]
	msg.Response = true
	msg.RecursionAvailable = true
	msg.Additionals = nil

	v4ByExit := map[string][4]byte{
		"exit-a":       {10, 1, 0, 1},
		"exit-b":       {10, 2, 0, 2},
		"exit-g2":      {10, 9, 0, 2},
		"exit-g3":      {10, 3, 0, 3},
		"exit-default": {10, 8, 0, 1},
		"exit-backup":  {10, 7, 0, 1},
	}
	v6ByExit := map[string][16]byte{
		"exit-a":       {0x2a, 0x00, 0x14, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		"exit-b":       {0x2a, 0x00, 0x14, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2},
		"exit-g2":      {0x2a, 0x00, 0x14, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9},
		"exit-default": {0x2a, 0x00, 0x14, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8},
		"exit-backup":  {0x2a, 0x00, 0x14, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7},
	}

	name := q.Name.String()
	if name == "g1-neg.test." && exit == "exit-a" {
		msg.RCode = dnsmessage.RCodeNameError
		out, _ := msg.Pack()
		return out
	}

	targetName := q.Name
	if name == "g1-cname.test." {
		cname := dnsmessage.MustNewName("edge-" + exit + ".cdn.test.")
		msg.Answers = append(msg.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.CNAMEResource{CNAME: cname},
		})
		targetName = cname
	}

	switch q.Type {
	case dnsmessage.TypeA:
		ip := v4ByExit[exit]
		if name == "g1-cname.test." {
			ip[3] = 99
		}
		if name == "g1-neg.test." {
			ip[3] = 44
		}
		msg.Answers = append(msg.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: targetName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: ip},
		})
	case dnsmessage.TypeAAAA:
		ip6 := v6ByExit[exit]
		msg.Answers = append(msg.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: targetName, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AAAAResource{AAAA: ip6},
		})
	case dnsmessage.TypeTXT:
		msg.Answers = append(msg.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.TXTResource{TXT: []string{exit}},
		})
	}
	out, err := msg.Pack()
	common.Must(err)
	return out
}

func (d *f5ProxyDoHDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	exit := d.exitOf(ctx)
	if exit == "elarni-block" {
		return nil, errors.New("blocked by policy blackhole")
	}
	d.mu.Lock()
	d.dials[exit]++
	d.mu.Unlock()

	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	d.open.Add(1)

	if dest.Network == net.Network_UDP {
		go func() {
			defer d.open.Add(-1)
			defer common.Close(downWriter)
			for {
				mb, err := upReader.ReadMultiBuffer()
				if err != nil {
					return
				}
				for _, b := range mb {
					d.mu.Lock()
					d.queries[exit]++
					d.mu.Unlock()
					if ans := f5AnswerPacket(exit, b.Bytes()); ans != nil {
						reply := buf.New()
						reply.Write(ans)
						reply.UDP = &dest
						_ = downWriter.WriteMultiBuffer(buf.MultiBuffer{reply})
					}
				}
				buf.ReleaseMulti(mb)
			}
		}()
	} else {
		far := cnc.NewConnection(
			cnc.ConnectionInputMulti(downWriter),
			cnc.ConnectionOutputMulti(upReader),
			cnc.ConnectionOnClose(downWriter),
		)
		go func() {
			defer d.open.Add(-1)
			defer far.Close()
			(&http2.Server{}).ServeConn(far, &http2.ServeConnOpts{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					query, _ := io.ReadAll(r.Body)
					d.mu.Lock()
					d.queries[exit]++
					d.mu.Unlock()
					w.Header().Set("Content-Type", "application/dns-message")
					_, _ = w.Write(f5AnswerPacket(exit, query))
				}),
			})
		}()
	}
	return &transport.Link{Reader: downReader, Writer: upWriter}, nil
}

// f5ForwardDialer simulates per-exit forwarded UDP resolvers (both default and scoped) using
// in-memory pipe connections, tracking dials, open/closed counts, and optional in-flight holds.
type f5ForwardDialer struct {
	mu           sync.Mutex
	dials        map[string]int
	closed       map[string]int
	open         atomic.Int64
	strictForced bool
	holdKey      string
	heldCh       chan struct{}
	release      chan struct{}
}

func newF5ForwardDialer() *f5ForwardDialer {
	return &f5ForwardDialer{
		dials:  make(map[string]int),
		closed: make(map[string]int),
	}
}

func (d *f5ForwardDialer) exitOf(ctx context.Context) string {
	if forced := session.GetForcedOutboundTagFromContext(ctx); forced != "" {
		return forced
	}
	if !d.strictForced {
		if key, ok := routing.DNSContextFromContext(ctx); ok && key.Member != "" {
			return key.Member
		}
	}
	if state, ok := routing.PinnedFromContext(ctx).(routing.Pinned); ok && state != nil && state.RuleSet() != "" {
		return "exit-" + state.RuleSet()
	}
	return "exit-default"
}

func (d *f5ForwardDialer) dialCount(tag string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.dials[tag]
}

func (d *f5ForwardDialer) closedCount(tag string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closed[tag]
}

func (d *f5ForwardDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	exit := d.exitOf(ctx)
	if exit == "elarni-block" {
		return nil, errors.New("blocked by policy blackhole")
	}
	label := fmt.Sprintf("%s@%s", exit, dest.NetAddr())
	d.mu.Lock()
	d.dials[exit]++
	d.dials[label]++
	d.mu.Unlock()

	clientConn, serverConn := gonet.Pipe()
	d.open.Add(1)
	go func() {
		defer func() {
			_ = serverConn.Close()
			d.open.Add(-1)
			d.mu.Lock()
			d.closed[exit]++
			d.closed[label]++
			d.mu.Unlock()
		}()
		packet := make([]byte, 2048)
		for {
			n, err := serverConn.Read(packet)
			if err != nil {
				return
			}
			raw := append([]byte(nil), packet[:n]...)
			var msg dnsmessage.Message
			var qname string
			if msg.Unpack(raw) == nil && len(msg.Questions) == 1 {
				qname = msg.Questions[0].Name.String()
			}
			d.mu.Lock()
			hold := d.holdKey != "" && d.holdKey == exit+":"+qname
			heldCh, rel := d.heldCh, d.release
			if hold {
				d.holdKey = ""
			}
			d.mu.Unlock()
			if hold {
				heldCh <- struct{}{}
				<-rel
			}
			if ans := f5AnswerPacket(exit, raw); ans != nil {
				if _, err := serverConn.Write(ans); err != nil {
					return
				}
			}
		}
	}()
	return stat.Connection(clientConn), nil
}

func (*f5ForwardDialer) DestIpAddress() net.IP                                     { return nil }
func (*f5ForwardDialer) SetOutboundGateway(_ context.Context, _ *session.Outbound) {}

func buildF5PolicyRouter(t *testing.T, rootDNS dns.Client, backupDNS dns.Client, withRecovery bool) (*router.Router, *f5ProxyStubManager) {
	t.Helper()
	tags := []string{"exit-a", "exit-b", "exit-g2", "exit-g3", "exit-default", "exit-backup", "elarni-block"}
	mgr := &f5ProxyStubManager{handlers: make(map[string]outbound.Handler, len(tags))}
	for _, tag := range tags {
		mgr.handlers[tag] = f5ProxyStubHandler{tag: tag}
	}
	mgr.def = mgr.handlers["exit-default"]

	makeRouterCfg := func(defaultBalancer string, defaultTag string) *router.Config {
		g1Rule := common.Must2(geodata.ParseDomainRule("domain:g1.test", geodata.Domain_Domain))
		g1Neg := common.Must2(geodata.ParseDomainRule("full:g1-neg.test", geodata.Domain_Full))
		g1Cname := common.Must2(geodata.ParseDomainRule("full:g1-cname.test", geodata.Domain_Full))
		g2Rule := common.Must2(geodata.ParseDomainRule("domain:g2.test", geodata.Domain_Domain))
		g3Rule := common.Must2(geodata.ParseDomainRule("domain:g3.test", geodata.Domain_Domain))
		defRule := common.Must2(geodata.ParseDomainRule("domain:default.test", geodata.Domain_Domain))

		balancers := []*router.BalancingRule{
			{Tag: "g1", OutboundSelector: []string{"exit-a", "exit-b"}},
			{Tag: "g2", OutboundSelector: []string{"exit-g2"}},
			{Tag: "g3", OutboundSelector: []string{"exit-g3"}},
		}
		rules := []*router.RoutingRule{
			{Domain: []*geodata.DomainRule{g1Rule, g1Neg, g1Cname}, TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: "g1"}},
			{Domain: []*geodata.DomainRule{g2Rule}, TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: "g2"}},
			{Domain: []*geodata.DomainRule{g3Rule}, TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: "g3"}},
		}
		if defaultBalancer != "" {
			balancers = append(balancers, &router.BalancingRule{Tag: defaultBalancer, OutboundSelector: []string{"exit-default", "exit-backup"}})
			rules = append(rules, &router.RoutingRule{Domain: []*geodata.DomainRule{defRule}, TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: defaultBalancer}})
		} else {
			rules = append(rules, &router.RoutingRule{Domain: []*geodata.DomainRule{defRule}, TargetTag: &router.RoutingRule_Tag{Tag: defaultTag}})
		}
		return &router.Config{
			DomainStrategy: router.Config_AsIs,
			BalancingRule:  balancers,
			Rule:           rules,
		}
	}

	r := new(router.Router)
	defBal, defTag := "", "exit-default"
	if withRecovery {
		defBal, defTag = "proxy", ""
	}
	common.Must(r.Init(context.Background(), makeRouterCfg(defBal, defTag), rootDNS, mgr, nil))
	if withRecovery {
		common.Must(r.InstallRuleSet("backup", makeRouterCfg("proxy", ""), backupDNS))
	}
	common.Must2(r.InstallPolicyGroups(router.PolicyConfig{
		Revision: 1,
		BlockTag: "elarni-block",
		Groups: []router.PolicyGroupConfig{
			{Balancer: "g1", Member: "exit-a", Members: []string{"exit-a", "exit-b"}},
			{Balancer: "g2", Member: "exit-g2", Members: []string{"exit-g2"}},
			{Balancer: "g3", Member: "exit-g3", Members: []string{"exit-g3"}},
		},
	}))
	if withRecovery {
		common.Must2(r.Select("proxy", "exit-backup", "backup"))
	}
	return r, mgr
}

func makeAppDNSForProxyTest(t *testing.T, disp routing.Dispatcher, withRecovery bool, scopedDest net.Destination) (*appdns.DNS, *appdns.DNS) {
	t.Helper()
	instance, err := core.New(&core.Config{})
	common.Must(err)
	common.Must(instance.AddFeature(disp))
	fakeHolder, err := fakedns.NewFakeDNSHolder()
	common.Must(err)
	common.Must(instance.AddFeature(fakeHolder))

	makeCfg := func(tag string) *appdns.Config {
		scopedDomains := []*geodata.DomainRule{
			common.Must2(geodata.ParseDomainRule("full:scoped.g1.test", geodata.Domain_Full)),
			common.Must2(geodata.ParseDomainRule("full:scoped.g2.test", geodata.Domain_Full)),
			common.Must2(geodata.ParseDomainRule("full:scoped.g3.test", geodata.Domain_Full)),
		}
		return &appdns.Config{
			QueryStrategy: appdns.QueryStrategy_USE_IP,
			Tag:           tag,
			NameServer: []*appdns.NameServer{
				{
					Address: &net.Endpoint{
						Network: net.Network_TCP,
						Address: net.NewIPOrDomain(net.DomainAddress("h2c://192.0.2.53:443/dns-query")),
						Port:    443,
					},
				},
				{
					Address: &net.Endpoint{
						Network: net.Network_UDP,
						Address: net.NewIPOrDomain(scopedDest.Address),
						Port:    uint32(scopedDest.Port),
					},
					Domain:       scopedDomains,
					SkipFallback: true,
				},
			},
		}
	}

	ctx := context.WithValue(context.Background(), core.XrayKey(1), instance)
	root, err := appdns.New(ctx, makeCfg("dns-own"))
	common.Must(err)
	var backup *appdns.DNS
	if withRecovery {
		backup, err = root.NewView("backup", makeCfg("dns-backup"))
		common.Must(err)
	}
	common.Must(root.Start())
	t.Cleanup(func() { _ = root.Close() })
	return root, backup
}

func unpackReply(t *testing.T, raw []byte) dnsmessage.Message {
	t.Helper()
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil {
		t.Fatalf("unpack DNS reply: %v", err)
	}
	return msg
}

func readReplyByID(t *testing.T, replies capturedWrites, wantID uint16) dnsmessage.Message {
	t.Helper()
	select {
	case mb := <-replies:
		raw := []byte(mb.String())
		buf.ReleaseMulti(mb)
		msg := unpackReply(t, raw)
		if msg.ID != wantID {
			t.Fatalf("reply ID = %d, want %d (rcode=%v)", msg.ID, wantID, msg.RCode)
		}
		return msg
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for reply ID %d", wantID)
		return dnsmessage.Message{}
	}
}

func askDomain(t *testing.T, writer *pipe.Writer, replies capturedWrites, id uint16, domain string, qType dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, namedQuery(id, domain, qType))))
	return readReplyByID(t, replies, id)
}

func settledContextIPv6(t *testing.T, c *ipv6Check, tag string, key routing.DNSContextKey) ipv6State {
	t.Helper()
	ck := ipv6ContextKey{inbound: tag, ctx: key}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		c.mu.Lock()
		r := c.contextRoutes[ck]
		if r != nil && !r.running && !r.checked.IsZero() {
			state := r.state
			c.mu.Unlock()
			c.probes.Wait()
			return state
		}
		c.mu.Unlock()
	}
	t.Fatalf("context IPv6 check did not settle for %+v", key)
	return ipv6Unknown
}

// Elarni F5 (PR 20): end-to-end verification through proxy/dns.Handler + real Router + real
// app/dns (both policy-only without Recovery AND with Recovery elarniRuleSets). Switches G1
// five times with active G2 and default upstreams and IPv6 checks, proving:
// - correct resolver egress per owner (G1, G2, default)
// - zero unrelated active upstream eviction (forwarded & scoped)
// - zero G2 / default IPv6 check reset
// - zero DoH HTTP/2 reuse across exits
// - zero stale negative (NXDOMAIN) or CNAME answers
// - clean in-flight forwarded query drain with zero socket/context leaks
// - fail-closed blocked group without disrupting G2 or default on the same link
// - bounded active contexts and IPv6 state across repeated switches.
func TestF5ProxyDNSFiveG1SwitchesWithAndWithoutRecovery(t *testing.T) {
	for _, withRecovery := range []bool{false, true} {
		name := "without_recovery_policy_only"
		if withRecovery {
			name = "with_recovery_elarni_rule_sets"
		}
		t.Run(name, func(t *testing.T) {
			dohDisp := newF5ProxyDoHDispatcher()
			scopedDest := net.UDPDestination(net.ParseAddress("192.0.2.77"), 53)
			defaultDest := net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)
			rootDNS, backupDNS := makeAppDNSForProxyTest(t, dohDisp, withRecovery, scopedDest)
			r, mgr := buildF5PolicyRouter(t, rootDNS, backupDNS, withRecovery)

			defaultExit := "exit-default"
			ruleSet := ""
			if withRecovery {
				defaultExit = "exit-backup"
				ruleSet = "backup"
			}

			// Track per-exit IPv6 probe dials: exit-a & exit-g2 have NO IPv6; exit-b & default HAVE IPv6.
			var v6Mu sync.Mutex
			v6Dials := map[string]int{}
			v6Check := newIPv6Check(
				func(ctx context.Context, _ string, dest net.Destination) (net.Conn, error) {
					exit := session.GetForcedOutboundTagFromContext(ctx)
					if exit == "" {
						exit = defaultExit
					}
					v6Mu.Lock()
					v6Dials[exit]++
					v6Mu.Unlock()
					clientConn, serverConn := gonet.Pipe()
					noV6 := exit == "exit-a" || exit == "exit-g2"
					if noV6 && isIPv6(dest.Address.IP().String()) {
						serverConn.Close()
						return clientConn, nil
					}
					go func() {
						defer serverConn.Close()
						if _, err := serverConn.Read(make([]byte, 16384)); err == nil {
							_, _ = serverConn.Write([]byte{22, 3, 3, 0, 1, 0})
						}
					}()
					return clientConn, nil
				},
				routeThrough(r, mgr),
				nil,
				[]ipv6Service{{tcp443(testV6a), tcp443(testV4a)}},
			)
			v6Check.routePinned = routePinnedThrough(r, mgr)
			v6Check.timeout = 100 * time.Millisecond
			t.Cleanup(v6Check.close)

			h := &Handler{
				client:   rootDNS,
				timeout:  time.Minute,
				router:   r,
				handlers: mgr,
				pinner:   r,
				ipv6:     v6Check,
				rules: []*DNSRule{
					{action: RuleAction_Direct, qTypes: []uint16{uint16(dnsmessage.TypeTXT)}},
				},
			}
			if withRecovery {
				common.Must(h.AddRuleSet("backup", &Config{
					CheckIpv6: true,
					Rule:      []*DNSRuleConfig{{Action: RuleAction_Direct, QType: []int32{int32(dnsmessage.TypeTXT)}}},
				}))
			}

			fwdDialer := newF5ForwardDialer()
			reader, writer := pipe.New(pipe.WithoutSizeLimit())
			replies := make(capturedWrites, 64)
			baseCtx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: defaultDest}})
			baseCtx = session.ContextWithInbound(baseCtx, &session.Inbound{Tag: "tun"})
			procDone := make(chan error, 1)
			go func() {
				procDone <- h.Process(r.Pin(baseCtx), &transport.Link{Reader: reader, Writer: replies}, fwdDialer)
			}()
			linkClosed := false
			closeLink := func() {
				if !linkClosed {
					linkClosed = true
					_ = writer.Close()
					<-procDone
				}
			}
			t.Cleanup(closeLink)

			var nextID uint16 = 1
			id := func() uint16 {
				v := nextID
				nextID++
				return v
			}

			assertA := func(domain, wantIP string) {
				t.Helper()
				msg := askDomain(t, writer, replies, id(), domain, dnsmessage.TypeA)
				if msg.RCode != dnsmessage.RCodeSuccess || len(msg.Answers) != 1 {
					t.Fatalf("A %s: rcode=%v answers=%d, want %s", domain, msg.RCode, len(msg.Answers), wantIP)
				}
				got := net.IP(msg.Answers[0].Body.(*dnsmessage.AResource).A[:]).String()
				if got != wantIP {
					t.Fatalf("A %s = %s, want %s", domain, got, wantIP)
				}
			}
			assertTXT := func(domain, wantExit string) {
				t.Helper()
				msg := askDomain(t, writer, replies, id(), domain, dnsmessage.TypeTXT)
				if msg.RCode != dnsmessage.RCodeSuccess || len(msg.Answers) != 1 {
					t.Fatalf("TXT %s: rcode=%v answers=%d, want %s", domain, msg.RCode, len(msg.Answers), wantExit)
				}
				got := msg.Answers[0].Body.(*dnsmessage.TXTResource).TXT[0]
				if got != wantExit {
					t.Fatalf("TXT %s = %q, want %q", domain, got, wantExit)
				}
			}

			// 1. Warm default, G2, and G1 (exit-a) across A, AAAA, forwarded TXT, and scoped TXT.
			wantDefIP := "10.8.0.1"
			if withRecovery {
				wantDefIP = "10.7.0.1"
			}
			assertA("default.test.", wantDefIP)
			assertA("g2.test.", "10.9.0.2")
			assertA("g1.test.", "10.1.0.1")
			assertA("g1-cname.test.", "10.1.0.99")
			if msg := askDomain(t, writer, replies, id(), "g1-neg.test.", dnsmessage.TypeA); msg.RCode != dnsmessage.RCodeNameError {
				t.Fatalf("initial g1-neg.test on exit-a rcode = %v, want NXDOMAIN", msg.RCode)
			}
			assertTXT("default.test.", defaultExit)
			assertTXT("g2.test.", "exit-g2")
			assertTXT("scoped.g2.test.", "exit-g2")
			assertTXT("g1.test.", "exit-a")
			assertTXT("scoped.g1.test.", "exit-a")

			// Trigger and settle IPv6 checks for default, G2, and G1(exit-a).
			_ = askDomain(t, writer, replies, id(), "default.test.", dnsmessage.TypeAAAA)
			if st := settled(t, v6Check, "tun"); st != ipv6Alive {
				t.Fatalf("default IPv6 state = %v, want alive", st)
			}
			_ = askDomain(t, writer, replies, id(), "g2.test.", dnsmessage.TypeAAAA)
			g2Key, _ := h.dnsContextFor(r.Repin(baseCtx), "tun", "g2.test.")
			if st := settledContextIPv6(t, v6Check, "tun", g2Key); st != ipv6Dead {
				t.Fatalf("G2 IPv6 state = %v, want dead", st)
			}
			if msg := askDomain(t, writer, replies, id(), "g2.test.", dnsmessage.TypeAAAA); len(msg.Answers) != 0 {
				t.Fatalf("G2 AAAA after dead check had %d answers, want 0", len(msg.Answers))
			}
			_ = askDomain(t, writer, replies, id(), "g1.test.", dnsmessage.TypeAAAA)
			g1KeyInit, _ := h.dnsContextFor(r.Repin(baseCtx), "tun", "g1.test.")
			if st := settledContextIPv6(t, v6Check, "tun", g1KeyInit); st != ipv6Dead {
				t.Fatalf("G1(exit-a) IPv6 state = %v, want dead", st)
			}
			if msg := askDomain(t, writer, replies, id(), "g1.test.", dnsmessage.TypeAAAA); len(msg.Answers) != 0 {
				t.Fatalf("G1(exit-a) AAAA after dead check had %d answers, want 0", len(msg.Answers))
			}

			// Snapshot baseline counters for default and G2 before 5 rapid G1 switches.
			defDoHDials := dohDisp.dialCount(defaultExit)
			g2DoHDials := dohDisp.dialCount("exit-g2")
			defFwdDials := fwdDialer.dialCount(defaultExit)
			g2FwdDials := fwdDialer.dialCount("exit-g2")
			v6Mu.Lock()
			defV6Dials := v6Dials[defaultExit]
			g2V6Dials := v6Dials["exit-g2"]
			v6Mu.Unlock()

			// 2. Switch G1 FIVE TIMES with active G2 and default upstreams!
			switches := []string{"exit-b", "exit-a", "exit-b", "exit-a", "exit-b"}
			for i, member := range switches {
				common.Must2(r.SelectPolicyGroup("g1", member))
				wantIP, wantCNAME := "10.1.0.1", "10.1.0.99"
				wantV6 := ipv6Dead
				if member == "exit-b" {
					wantIP, wantCNAME = "10.2.0.2", "10.2.0.99"
					wantV6 = ipv6Alive
				}
				assertA("g1.test.", wantIP)
				assertA("g1-cname.test.", wantCNAME)
				if member == "exit-a" {
					if msg := askDomain(t, writer, replies, id(), "g1-neg.test.", dnsmessage.TypeA); msg.RCode != dnsmessage.RCodeNameError {
						t.Fatalf("switch %d (%s) g1-neg.test rcode = %v, want NXDOMAIN", i+1, member, msg.RCode)
					}
				} else {
					assertA("g1-neg.test.", "10.2.0.44")
				}
				assertTXT("g1.test.", member)
				assertTXT("scoped.g1.test.", member)

				// G1's own IPv6 state tracks the new exit!
				_ = askDomain(t, writer, replies, id(), "g1.test.", dnsmessage.TypeAAAA)
				g1CurKey, _ := h.dnsContextFor(r.Repin(baseCtx), "tun", "g1.test.")
				if st := settledContextIPv6(t, v6Check, "tun", g1CurKey); st != wantV6 {
					t.Fatalf("switch %d (%s): G1 IPv6 state = %v, want %v", i+1, member, st, wantV6)
				}
				msgV6 := askDomain(t, writer, replies, id(), "g1.test.", dnsmessage.TypeAAAA)
				if (wantV6 == ipv6Dead && len(msgV6.Answers) != 0) || (wantV6 == ipv6Alive && len(msgV6.Answers) != 1) {
					t.Fatalf("switch %d (%s): G1 AAAA answers = %d for state %v", i+1, member, len(msgV6.Answers), wantV6)
				}

				// Active G2 and default queries continue cleanly on their original upstreams & caches!
				assertA("default.test.", wantDefIP)
				assertA("g2.test.", "10.9.0.2")
				assertTXT("default.test.", defaultExit)
				assertTXT("g2.test.", "exit-g2")
				assertTXT("scoped.g2.test.", "exit-g2")
				if msg := askDomain(t, writer, replies, id(), "g2.test.", dnsmessage.TypeAAAA); len(msg.Answers) != 0 {
					t.Fatalf("switch %d: G2 AAAA had %d answers, want 0 (G2 IPv6 state reset!)", i+1, len(msg.Answers))
				}
				if msg := askDomain(t, writer, replies, id(), "default.test.", dnsmessage.TypeAAAA); len(msg.Answers) != 1 {
					t.Fatalf("switch %d: default AAAA had %d answers, want 1", i+1, len(msg.Answers))
				}
			}

			// Verify ZERO DoH re-dial / eviction for default and G2, and fresh DoH dials per G1 switch.
			if dohDisp.dialCount(defaultExit) != defDoHDials {
				t.Fatalf("default DoH redialed during 5 G1 switches: %d -> %d", defDoHDials, dohDisp.dialCount(defaultExit))
			}
			if dohDisp.dialCount("exit-g2") != g2DoHDials {
				t.Fatalf("G2 DoH redialed during 5 G1 switches: %d -> %d", g2DoHDials, dohDisp.dialCount("exit-g2"))
			}
			// G1 visited exit-a 3 times (init + 2 switches) and exit-b 3 times (3 switches) -> 3 + 3 distinct DoH connections.
			if dohDisp.dialCount("exit-a") != 3 || dohDisp.dialCount("exit-b") != 3 {
				t.Fatalf("DoH connection reuse detected across G1 exits: exit-a=%d exit-b=%d, want 3 and 3",
					dohDisp.dialCount("exit-a"), dohDisp.dialCount("exit-b"))
			}

			// Verify ZERO eviction / close / re-dial of active default and G2 forwarded & scoped upstreams!
			if fwdDialer.dialCount(defaultExit) != defFwdDials || fwdDialer.closedCount(defaultExit) != 0 {
				t.Fatalf("default forwarded upstream disturbed by 5 G1 switches: dials %d->%d closed=%d",
					defFwdDials, fwdDialer.dialCount(defaultExit), fwdDialer.closedCount(defaultExit))
			}
			if fwdDialer.dialCount("exit-g2") != g2FwdDials || fwdDialer.closedCount("exit-g2") != 0 {
				t.Fatalf("G2 forwarded/scoped upstreams disturbed by 5 G1 switches: dials %d->%d closed=%d",
					g2FwdDials, fwdDialer.dialCount("exit-g2"), fwdDialer.closedCount("exit-g2"))
			}

			// Verify ZERO G2 or default IPv6 check resets across all 5 G1 switches!
			v6Mu.Lock()
			defV6After := v6Dials[defaultExit]
			g2V6After := v6Dials["exit-g2"]
			v6Mu.Unlock()
			if defV6After != defV6Dials {
				t.Fatalf("default IPv6 check reset during 5 G1 switches: dials %d -> %d", defV6Dials, defV6After)
			}
			if g2V6After != g2V6Dials {
				t.Fatalf("G2 IPv6 check reset during 5 G1 switches: dials %d -> %d", g2V6Dials, g2V6After)
			}

			// 3. In-flight forwarded query on G1(exit-b) drains cleanly after G1 switches to exit-a.
			heldCh := make(chan struct{}, 1)
			relCh := make(chan struct{})
			fwdDialer.mu.Lock()
			fwdDialer.holdKey = "exit-b:drain.g1.test."
			fwdDialer.heldCh = heldCh
			fwdDialer.release = relCh
			fwdDialer.mu.Unlock()

			heldID := id()
			common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, namedQuery(heldID, "drain.g1.test.", dnsmessage.TypeTXT))))
			select {
			case <-heldCh:
			case <-time.After(5 * time.Second):
				t.Fatal("in-flight G1(exit-b) TXT query did not reach resolver")
			}

			// Switch G1 to exit-a while exit-b has an in-flight query; send a new query on exit-a.
			common.Must2(r.SelectPolicyGroup("g1", "exit-a"))
			newID := id()
			common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, namedQuery(newID, "drain.g1.test.", dnsmessage.TypeTXT))))
			if msg := readReplyByID(t, replies, newID); msg.Answers[0].Body.(*dnsmessage.TXTResource).TXT[0] != "exit-a" {
				t.Fatalf("new G1 query answered by %v, want exit-a", msg.Answers)
			}

			// Release the in-flight query on retired exit-b; its answer must still reach the app.
			close(relCh)
			if msg := readReplyByID(t, replies, heldID); msg.Answers[0].Body.(*dnsmessage.TXTResource).TXT[0] != "exit-b" {
				t.Fatalf("draining G1 query answered by %v, want exit-b", msg.Answers)
			}

			// 4. Blocked policy group (member="") fails closed (SERVFAIL) without disturbing G2/default.
			common.Must2(r.SelectPolicyGroup("g1", ""))
			if msg := askDomain(t, writer, replies, id(), "g1.test.", dnsmessage.TypeA); msg.RCode != dnsmessage.RCodeServerFailure {
				t.Fatalf("blocked G1 A rcode = %v, want SERVFAIL", msg.RCode)
			}
			if msg := askDomain(t, writer, replies, id(), "g1.test.", dnsmessage.TypeTXT); msg.RCode != dnsmessage.RCodeServerFailure {
				t.Fatalf("blocked G1 TXT rcode = %v, want SERVFAIL", msg.RCode)
			}
			// G2 and default still work on the exact same app DNS connection!
			assertA("default.test.", wantDefIP)
			assertA("g2.test.", "10.9.0.2")
			assertTXT("default.test.", defaultExit)
			assertTXT("g2.test.", "exit-g2")

			// 5. Bounded memory / context counts across 20 additional G1 switches.
			for i := range 20 {
				m := "exit-a"
				if i%2 == 1 {
					m = "exit-b"
				}
				common.Must2(r.SelectPolicyGroup("g1", m))
				assertA("g1.test.", map[string]string{"exit-a": "10.1.0.1", "exit-b": "10.2.0.2"}[m])
				assertTXT("g1.test.", m)
			}
			if active, retiring := rootDNS.ActiveContextCount(), rootDNS.RetiringContextCount(); active != 3 || retiring != 0 {
				t.Fatalf("after repeated switches (ruleSet=%q): app/dns active=%d retiring=%d, want 3 and 0", ruleSet, active, retiring)
			}
			v6Check.mu.Lock()
			ctxRouteCount := len(v6Check.contextRoutes)
			v6Check.mu.Unlock()
			if ctxRouteCount > 2 {
				t.Fatalf("ipv6Check contextRoutes grew unbounded: %d, want <= 2", ctxRouteCount)
			}

			// Closing link and DNS leaves zero leaked sockets.
			closeLink()
			common.Must(rootDNS.Close())
			deadline := time.Now().Add(3 * time.Second)
			for (fwdDialer.open.Load() != 0 || dohDisp.open.Load() != 0) && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if fwdDialer.open.Load() != 0 || dohDisp.open.Load() != 0 {
				t.Fatalf("leaked sockets after close: forwarded=%d doh=%d", fwdDialer.open.Load(), dohDisp.open.Load())
			}
		})
	}
}

// Elarni F5 (PR 20): exhausting active context/upstream caps on proxy/dns fails closed with
// SERVFAIL for the new owner without reusing or evicting existing active owners (G1, G2) or
// tearing down their shared DNS connection.
func TestF5ProxyDNSContextCapExhaustionFailsClosed(t *testing.T) {
	dohDisp := newF5ProxyDoHDispatcher()
	scopedDest := net.UDPDestination(net.ParseAddress("192.0.2.77"), 53)
	defaultDest := net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)
	rootDNS, _ := makeAppDNSForProxyTest(t, dohDisp, false, scopedDest)
	rootDNS.SetMaxContexts(2)
	r, mgr := buildF5PolicyRouter(t, rootDNS, nil, false)

	h := &Handler{
		client:   rootDNS,
		timeout:  time.Minute,
		router:   r,
		handlers: mgr,
		pinner:   r,
		rules: []*DNSRule{
			{action: RuleAction_Direct, qTypes: []uint16{uint16(dnsmessage.TypeTXT)}},
		},
	}
	h.SetMaxUpstreams(2)

	fwdDialer := newF5ForwardDialer()
	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	replies := make(capturedWrites, 32)
	baseCtx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: defaultDest}})
	baseCtx = session.ContextWithInbound(baseCtx, &session.Inbound{Tag: "tun"})
	done := make(chan error, 1)
	go func() {
		done <- h.Process(r.Pin(baseCtx), &transport.Link{Reader: reader, Writer: replies}, fwdDialer)
	}()
	t.Cleanup(func() {
		_ = writer.Close()
		<-done
	})

	// Activate G1 and G2 (fills cap=2 for app/dns contexts, forwarded upstreams, and scoped upstreams).
	if msg := askDomain(t, writer, replies, 1, "g1.test.", dnsmessage.TypeA); msg.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("g1 A failed: %v", msg.RCode)
	}
	if msg := askDomain(t, writer, replies, 2, "g2.test.", dnsmessage.TypeA); msg.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("g2 A failed: %v", msg.RCode)
	}
	if msg := askDomain(t, writer, replies, 3, "g1.test.", dnsmessage.TypeTXT); msg.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("g1 TXT failed: %v", msg.RCode)
	}
	if msg := askDomain(t, writer, replies, 4, "g2.test.", dnsmessage.TypeTXT); msg.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("g2 TXT failed: %v", msg.RCode)
	}
	if msg := askDomain(t, writer, replies, 5, "scoped.g1.test.", dnsmessage.TypeTXT); msg.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("g1 scoped TXT failed: %v", msg.RCode)
	}
	if msg := askDomain(t, writer, replies, 6, "scoped.g2.test.", dnsmessage.TypeTXT); msg.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("g2 scoped TXT failed: %v", msg.RCode)
	}

	g2DoHDials := dohDisp.dialCount("exit-g2")
	g2FwdDials := fwdDialer.dialCount("exit-g2")

	// G3 (3rd distinct owner) exceeds cap=2 on every path: must fail closed with SERVFAIL and zero dials.
	if msg := askDomain(t, writer, replies, 7, "g3.test.", dnsmessage.TypeA); msg.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("g3 A over cap got rcode %v, want SERVFAIL", msg.RCode)
	}
	if msg := askDomain(t, writer, replies, 8, "g3.test.", dnsmessage.TypeTXT); msg.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("g3 TXT over cap got rcode %v, want SERVFAIL", msg.RCode)
	}
	if msg := askDomain(t, writer, replies, 9, "scoped.g3.test.", dnsmessage.TypeTXT); msg.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("g3 scoped TXT over cap got rcode %v, want SERVFAIL", msg.RCode)
	}
	if dohDisp.dialCount("exit-g3") != 0 || fwdDialer.dialCount("exit-g3") != 0 {
		t.Fatalf("g3 dialed despite cap exhaustion: doh=%d fwd=%d", dohDisp.dialCount("exit-g3"), fwdDialer.dialCount("exit-g3"))
	}

	// Switching existing owner G1 STILL succeeds at cap=2 while G2 stays active and untouched!
	common.Must2(r.SelectPolicyGroup("g1", "exit-b"))
	if msg := askDomain(t, writer, replies, 10, "g1.test.", dnsmessage.TypeA); msg.RCode != dnsmessage.RCodeSuccess ||
		net.IP(msg.Answers[0].Body.(*dnsmessage.AResource).A[:]).String() != "10.2.0.2" {
		t.Fatalf("g1 switch at cap A failed: rcode=%v answers=%v", msg.RCode, msg.Answers)
	}
	if msg := askDomain(t, writer, replies, 11, "g1.test.", dnsmessage.TypeTXT); msg.RCode != dnsmessage.RCodeSuccess ||
		msg.Answers[0].Body.(*dnsmessage.TXTResource).TXT[0] != "exit-b" {
		t.Fatalf("g1 switch at cap TXT failed: rcode=%v answers=%v", msg.RCode, msg.Answers)
	}
	if msg := askDomain(t, writer, replies, 12, "g2.test.", dnsmessage.TypeTXT); msg.RCode != dnsmessage.RCodeSuccess ||
		msg.Answers[0].Body.(*dnsmessage.TXTResource).TXT[0] != "exit-g2" {
		t.Fatalf("g2 TXT after cap exhaustion failed: rcode=%v answers=%v", msg.RCode, msg.Answers)
	}
	if dohDisp.dialCount("exit-g2") != g2DoHDials || fwdDialer.dialCount("exit-g2") != g2FwdDials || fwdDialer.closedCount("exit-g2") != 0 {
		t.Fatalf("g2 was evicted during cap exhaustion: doh=%d->%d fwd=%d->%d closed=%d",
			g2DoHDials, dohDisp.dialCount("exit-g2"), g2FwdDials, fwdDialer.dialCount("exit-g2"), fwdDialer.closedCount("exit-g2"))
	}
}

// Regression for Round 1 Finding #2: a fixed-exit route (FlowOwnerFixed -> exit-b) must pin DNS
// egress to exit-b (zero default dials) across DoH, forwarded TXT, and scoped TXT, and isolate its
// IPv6 check state from both default and policy-group switches.
func TestF5ProxyDNSFixedExitPinsEgressAndIsolatesIPv6(t *testing.T) {
	defaultDest := net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)
	scopedDest := net.UDPDestination(net.ParseAddress("192.0.2.77"), 53)
	dohDisp := newF5ProxyDoHDispatcher()

	// Build app/dns with a custom-tagged DoH server + a scoped UDP server for scoped.fixed.test.
	instance, err := core.New(&core.Config{})
	common.Must(err)
	common.Must(instance.AddFeature(dohDisp))
	fakeHolder, err := fakedns.NewFakeDNSHolder()
	common.Must(err)
	common.Must(instance.AddFeature(fakeHolder))
	scopedRule := common.Must2(geodata.ParseDomainRule("full:scoped.fixed.test", geodata.Domain_Full))
	dnsCfg := &appdns.Config{
		QueryStrategy: appdns.QueryStrategy_USE_IP,
		Tag:           "dns-own",
		NameServer: []*appdns.NameServer{
			{
				Tag: "custom-doh-tag",
				Address: &net.Endpoint{
					Network: net.Network_TCP,
					Address: net.NewIPOrDomain(net.DomainAddress("h2c://192.0.2.53:443/dns-query")),
					Port:    443,
				},
			},
			{
				Tag: "custom-scoped-tag",
				Address: &net.Endpoint{
					Network: net.Network_UDP,
					Address: net.NewIPOrDomain(scopedDest.Address),
					Port:    uint32(scopedDest.Port),
				},
				Domain:       []*geodata.DomainRule{scopedRule},
				SkipFallback: true,
			},
		},
	}
	rootDNS, err := appdns.New(context.WithValue(context.Background(), core.XrayKey(1), instance), dnsCfg)
	common.Must(err)
	common.Must(rootDNS.Start())
	t.Cleanup(func() { _ = rootDNS.Close() })

	// Router with default handler exit-default, policy group g1, and fixed rule fixed.test -> exit-b.
	tags := []string{"exit-a", "exit-b", "exit-default", "elarni-block"}
	mgr := &f5ProxyStubManager{handlers: make(map[string]outbound.Handler, len(tags))}
	for _, tag := range tags {
		mgr.handlers[tag] = f5ProxyStubHandler{tag: tag}
	}
	mgr.def = mgr.handlers["exit-default"]
	r := new(router.Router)
	common.Must(r.Init(context.Background(), &router.Config{
		DomainStrategy: router.Config_AsIs,
		BalancingRule:  []*router.BalancingRule{{Tag: "g1", OutboundSelector: []string{"exit-a", "exit-b"}}},
		Rule: []*router.RoutingRule{
			{
				Domain:    []*geodata.DomainRule{common.Must2(geodata.ParseDomainRule("domain:g1.test", geodata.Domain_Domain))},
				TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: "g1"},
			},
			{
				Domain:    []*geodata.DomainRule{common.Must2(geodata.ParseDomainRule("domain:fixed.test", geodata.Domain_Domain))},
				TargetTag: &router.RoutingRule_Tag{Tag: "exit-b"},
			},
		},
	}, rootDNS, mgr, nil))
	common.Must2(r.InstallPolicyGroups(router.PolicyConfig{
		Revision: 1,
		BlockTag: "elarni-block",
		Groups:   []router.PolicyGroupConfig{{Balancer: "g1", Member: "exit-a", Members: []string{"exit-a", "exit-b"}}},
	}))

	// IPv6 check: exit-default is IPv6-alive, fixed exit-b is IPv6-dead, g1(exit-a) is IPv6-alive.
	var probeMu sync.Mutex
	probeCounts := map[string]int{}
	probeDial := func(ctx context.Context, _ string, dest net.Destination) (net.Conn, error) {
		exit := session.GetForcedOutboundTagFromContext(ctx)
		if exit == "" {
			exit = "exit-default"
		}
		probeMu.Lock()
		probeCounts[exit]++
		probeMu.Unlock()
		clientConn, serverConn := gonet.Pipe()
		if dest.Address.Family().IsIPv6() && exit == "exit-b" {
			_ = serverConn.Close()
			return clientConn, nil
		}
		go func() {
			defer serverConn.Close()
			if _, err := serverConn.Read(make([]byte, 16384)); err == nil {
				_, _ = serverConn.Write([]byte{22, 3, 3, 0, 1, 0})
			}
		}()
		return clientConn, nil
	}
	v6Check := newIPv6Check(probeDial, routeThrough(r, mgr), nil, []ipv6Service{{tcp443("2606:4700:4700::1111"), tcp443("1.1.1.1")}})
	v6Check.routePinned = routePinnedThrough(r, mgr)
	v6Check.timeout = time.Second
	t.Cleanup(v6Check.close)

	h := &Handler{
		client:   rootDNS,
		router:   r,
		handlers: mgr,
		pinner:   r,
		ipv6:     v6Check,
		timeout:  time.Minute,
		rules:    []*DNSRule{{action: RuleAction_Direct, qTypes: []uint16{uint16(dnsmessage.TypeTXT)}}},
	}

	fwdDialer := newF5ForwardDialer()
	fwdDialer.strictForced = true
	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	replies := make(capturedWrites, 64)
	baseCtx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: defaultDest}})
	baseCtx = session.ContextWithInbound(baseCtx, &session.Inbound{Tag: "tun"})
	done := make(chan error, 1)
	go func() {
		done <- h.Process(r.Pin(baseCtx), &transport.Link{Reader: reader, Writer: replies}, fwdDialer)
	}()
	t.Cleanup(func() {
		_ = writer.Close()
		<-done
	})

	// 1. Fixed exit-b queries MUST egress through exit-b with ZERO default dials (even with custom-tagged DoH).
	if msg := askDomain(t, writer, replies, 1, "fixed.test.", dnsmessage.TypeA); msg.RCode != dnsmessage.RCodeSuccess ||
		net.IP(msg.Answers[0].Body.(*dnsmessage.AResource).A[:]).String() != "10.2.0.2" {
		t.Fatalf("fixed.test A = rcode %v answers %v, want 10.2.0.2", msg.RCode, msg.Answers)
	}
	if msg := askDomain(t, writer, replies, 2, "fixed.test.", dnsmessage.TypeTXT); msg.RCode != dnsmessage.RCodeSuccess ||
		msg.Answers[0].Body.(*dnsmessage.TXTResource).TXT[0] != "exit-b" {
		t.Fatalf("fixed.test TXT = rcode %v answers %v, want exit-b", msg.RCode, msg.Answers)
	}
	if msg := askDomain(t, writer, replies, 3, "scoped.fixed.test.", dnsmessage.TypeTXT); msg.RCode != dnsmessage.RCodeSuccess ||
		msg.Answers[0].Body.(*dnsmessage.TXTResource).TXT[0] != "exit-b" {
		t.Fatalf("scoped.fixed.test TXT = rcode %v answers %v, want exit-b", msg.RCode, msg.Answers)
	}
	if dohDisp.dialCount("exit-default") != 0 || fwdDialer.dialCount("exit-default") != 0 {
		t.Fatalf("fixed exit-b leaked dials to exit-default: doh=%d fwd=%d",
			dohDisp.dialCount("exit-default"), fwdDialer.dialCount("exit-default"))
	}

	// 2. IPv6 state of fixed exit-b is isolated from default and survives G1 switches.
	_ = askDomain(t, writer, replies, 4, "fixed.test.", dnsmessage.TypeAAAA)
	fixedKey, _ := h.dnsContextFor(r.Repin(baseCtx), "tun", "fixed.test.")
	if fixedKey.Owner.Role != routing.FlowOwnerFixed || !fixedKey.PinEgress() {
		t.Fatalf("fixedKey = %+v, want FlowOwnerFixed with PinEgress=true", fixedKey)
	}
	if st := settledContextIPv6(t, v6Check, "tun", fixedKey); st != ipv6Dead {
		t.Fatalf("fixed exit-b IPv6 state = %v, want dead", st)
	}
	if msg := askDomain(t, writer, replies, 5, "fixed.test.", dnsmessage.TypeAAAA); len(msg.Answers) != 0 {
		t.Fatalf("fixed.test AAAA after dead check = %d records, want 0", len(msg.Answers))
	}

	// Default keeps its own IPv6-alive state (not poisoned by fixed exit-b).
	_ = askDomain(t, writer, replies, 6, "default.test.", dnsmessage.TypeAAAA)
	if st := settled(t, v6Check, "tun"); st != ipv6Alive {
		t.Fatalf("default IPv6 state = %v, want alive", st)
	}
	if msg := askDomain(t, writer, replies, 7, "default.test.", dnsmessage.TypeAAAA); len(msg.Answers) != 1 {
		t.Fatalf("default.test AAAA = %d records, want 1", len(msg.Answers))
	}

	// Switch G1 and confirm fixed exit-b's IPv6 state is NOT reset.
	probeMu.Lock()
	fixedProbesBefore := probeCounts["exit-b"]
	probeMu.Unlock()
	common.Must2(r.SelectPolicyGroup("g1", "exit-b"))
	common.Must2(r.SelectPolicyGroup("g1", "exit-a"))
	if msg := askDomain(t, writer, replies, 8, "fixed.test.", dnsmessage.TypeAAAA); len(msg.Answers) != 0 {
		t.Fatalf("fixed.test AAAA after G1 switches = %d records, want 0", len(msg.Answers))
	}
	probeMu.Lock()
	fixedProbesAfter := probeCounts["exit-b"]
	probeMu.Unlock()
	if fixedProbesAfter != fixedProbesBefore {
		t.Fatalf("fixed exit-b IPv6 check was reset by G1 switches: probes %d -> %d", fixedProbesBefore, fixedProbesAfter)
	}
}

// Regression for Round 1 Finding #3: dial-time internet.LookupForIPContext through the real router
// must isolate Recovery lookups across member switches within the same rule set (retiring the old
// Recovery context so stale answers are never reused) and isolate fixed-exit lookups by selected tag.
func TestF5RecoveryDialLookupIsolatesAcrossMemberSwitchesInSameRuleSet(t *testing.T) {
	tags := []string{"exit-a", "exit-b", "exit-default"}
	mgr := &f5ProxyStubManager{handlers: make(map[string]outbound.Handler, len(tags))}
	for _, tag := range tags {
		mgr.handlers[tag] = f5ProxyStubHandler{tag: tag}
	}
	mgr.def = mgr.handlers["exit-default"]

	var r *router.Router
	disp := newF5ProxyDoHDispatcher()
	disp.routeExit = func(ctx context.Context) string {
		pinnedCtx := r.Pin(ctx)
		rctx := &routing_session.Context{
			Inbound:  session.InboundFromContext(pinnedCtx),
			Outbound: &session.Outbound{Target: net.TCPDestination(net.ParseAddress("192.0.2.53"), 443)},
			Pinned:   routing.PinnedFromContext(pinnedCtx),
		}
		if route, err := r.MatchPinnedRoute(rctx); err == nil {
			return route.GetOutboundTag()
		}
		return "exit-default"
	}

	instance, err := core.New(&core.Config{})
	common.Must(err)
	common.Must(instance.AddFeature(disp))
	rootDNS, err := appdns.New(context.WithValue(context.Background(), core.XrayKey(1), instance), &appdns.Config{
		QueryStrategy: appdns.QueryStrategy_USE_IP4,
		Tag:           "dns-own",
		NameServer: []*appdns.NameServer{{
			Address: &net.Endpoint{
				Network: net.Network_TCP,
				Address: net.NewIPOrDomain(net.DomainAddress("h2c://192.0.2.53:443/dns-query")),
				Port:    443,
			},
		}},
	})
	common.Must(err)
	common.Must(rootDNS.Start())
	t.Cleanup(func() { _ = rootDNS.Close() })

	r = new(router.Router)
	common.Must(r.Init(context.Background(), &router.Config{
		DomainStrategy: router.Config_AsIs,
		BalancingRule:  []*router.BalancingRule{{Tag: "proxy", OutboundSelector: []string{"exit-a", "exit-b"}}},
		Rule: []*router.RoutingRule{{
			Networks:  []net.Network{net.Network_TCP, net.Network_UDP},
			TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: "proxy"},
		}},
	}, rootDNS, mgr, nil))

	baseCtx := internet.ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) {
		return rootDNS, mgr
	})

	// 1. Select Recovery member exit-a in the base rule set "" and resolve via LookupForIPContext.
	common.Must2(r.Select("proxy", "exit-a", ""))
	ctxA := r.Pin(baseCtx)
	ipsA, err := internet.LookupForIPContext(ctxA, "site.test", internet.DomainStrategy_USE_IP4, nil)
	if err != nil || len(ipsA) != 1 || ipsA[0].String() != "10.1.0.1" {
		t.Fatalf("Recovery exit-a lookup = %v (%v), want 10.1.0.1", ipsA, err)
	}
	if rootDNS.ActiveContextCount() != 1 {
		t.Fatalf("ActiveContextCount after exit-a lookup = %d, want 1", rootDNS.ActiveContextCount())
	}

	// 2. Switch Recovery member to exit-b within the SAME base rule set "": old Recovery context must
	// retire immediately and the next LookupForIPContext must return exit-b's answer (not cached 10.1.0.1).
	common.Must2(r.Select("proxy", "exit-b", ""))
	if rootDNS.ActiveContextCount() != 0 {
		t.Fatalf("old Recovery context was not retired on same-rule-set switch: active=%d", rootDNS.ActiveContextCount())
	}
	ctxB := r.Pin(baseCtx)
	ipsB, err := internet.LookupForIPContext(ctxB, "site.test", internet.DomainStrategy_USE_IP4, nil)
	if err != nil || len(ipsB) != 1 || ipsB[0].String() != "10.2.0.2" {
		t.Fatalf("Recovery exit-b lookup = %v (%v), want 10.2.0.2 (stale exit-a answer reused!)", ipsB, err)
	}

	// 3. Fixed-exit dial-time LookupForIPContext (FlowOwnerFixed + selectedTag) pins egress to exit-a
	// even while Recovery is currently on exit-b, without touching exit-b's Recovery context.
	exitBDialsBefore := disp.dialCount("exit-b")
	fixedCtx := r.Pin(baseCtx)
	fixedCtx = routing.ContextWithFlowOwner(fixedCtx, routing.FlowOwnerKey{Role: routing.FlowOwnerFixed})
	fixedCtx = session.ContextWithOutbounds(fixedCtx, []*session.Outbound{{Tag: "exit-a"}})
	ipsFixed, err := internet.LookupForIPContext(fixedCtx, "site.test", internet.DomainStrategy_USE_IP4, nil)
	if err != nil || len(ipsFixed) != 1 || ipsFixed[0].String() != "10.1.0.1" {
		t.Fatalf("Fixed exit-a lookup = %v (%v), want 10.1.0.1", ipsFixed, err)
	}
	if disp.dialCount("exit-b") != exitBDialsBefore {
		t.Fatalf("Fixed exit-a lookup dialed Recovery exit-b: %d -> %d", exitBDialsBefore, disp.dialCount("exit-b"))
	}
}

// Regression for Round 1 Finding #6: moving Recovery from "backup" back to the base rule set ""
// must retire and drain departed-view upstreams in both forwarded and scoped pools so capacity at
// cap = 1 is immediately freed for the new view without touching active owners in the current view.
func TestF5ProxyDNSDepartedRecoveryViewFreesUpstreamCapacityAtCapOne(t *testing.T) {
	defaultDest := net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)
	scopedDest := net.UDPDestination(net.ParseAddress("192.0.2.77"), 53)
	dohDisp := newF5ProxyDoHDispatcher()
	rootDNS, backupDNS := makeAppDNSForProxyTest(t, dohDisp, true, scopedDest)
	r, mgr := buildF5PolicyRouter(t, rootDNS, backupDNS, true)

	h := &Handler{
		client:       rootDNS,
		router:       r,
		handlers:     mgr,
		pinner:       r,
		timeout:      time.Minute,
		rules:        []*DNSRule{{action: RuleAction_Direct, qTypes: []uint16{uint16(dnsmessage.TypeTXT)}}},
		maxUpstreams: 1,
	}
	common.Must(h.AddRuleSet("backup", &Config{
		Rule: []*DNSRuleConfig{{Action: RuleAction_Direct, QType: []int32{int32(dnsmessage.TypeTXT)}}},
	}))

	fwdDialer := newF5ForwardDialer()
	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	replies := make(capturedWrites, 64)
	baseCtx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: defaultDest}})
	baseCtx = session.ContextWithInbound(baseCtx, &session.Inbound{Tag: "tun"})
	done := make(chan error, 1)
	go func() {
		done <- h.Process(r.Pin(baseCtx), &transport.Link{Reader: reader, Writer: replies}, fwdDialer)
	}()
	t.Cleanup(func() {
		_ = writer.Close()
		<-done
	})

	// 1. On "backup", G1 opens 1 forwarded TXT upstream and 1 scoped TXT upstream (filling cap=1 in both pools).
	if msg := askDomain(t, writer, replies, 1, "g1.test.", dnsmessage.TypeTXT); msg.RCode != dnsmessage.RCodeSuccess ||
		msg.Answers[0].Body.(*dnsmessage.TXTResource).TXT[0] != "exit-a" {
		t.Fatalf("backup G1 forwarded TXT = rcode %v answers %v, want exit-a", msg.RCode, msg.Answers)
	}
	if msg := askDomain(t, writer, replies, 2, "scoped.g1.test.", dnsmessage.TypeTXT); msg.RCode != dnsmessage.RCodeSuccess ||
		msg.Answers[0].Body.(*dnsmessage.TXTResource).TXT[0] != "exit-a" {
		t.Fatalf("backup G1 scoped TXT = rcode %v answers %v, want exit-a", msg.RCode, msg.Answers)
	}

	// Within the SAME rule set ("backup"), G2 must STILL fail closed at cap=1 (zero eviction of active G1).
	if msg := askDomain(t, writer, replies, 3, "g2.test.", dnsmessage.TypeTXT); msg.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("same-view G2 forwarded TXT at cap=1 got %v, want SERVFAIL", msg.RCode)
	}
	if msg := askDomain(t, writer, replies, 4, "scoped.g2.test.", dnsmessage.TypeTXT); msg.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("same-view G2 scoped TXT at cap=1 got %v, want SERVFAIL", msg.RCode)
	}
	if fwdDialer.closedCount("exit-a") != 0 {
		t.Fatalf("active backup G1 upstream was closed during same-view cap exhaustion: closed=%d", fwdDialer.closedCount("exit-a"))
	}

	// 2. Move Recovery from "backup" back to the base rule set "".
	// Both forwarded and scoped G1 TXT queries MUST succeed at cap=1 and close the departed "backup" upstreams.
	common.Must2(r.Select("proxy", "exit-default", ""))
	if msg := askDomain(t, writer, replies, 5, "g1.test.", dnsmessage.TypeTXT); msg.RCode != dnsmessage.RCodeSuccess ||
		msg.Answers[0].Body.(*dnsmessage.TXTResource).TXT[0] != "exit-a" {
		t.Fatalf("base G1 forwarded TXT after Recovery move = rcode %v answers %v, want exit-a", msg.RCode, msg.Answers)
	}
	if msg := askDomain(t, writer, replies, 6, "scoped.g1.test.", dnsmessage.TypeTXT); msg.RCode != dnsmessage.RCodeSuccess ||
		msg.Answers[0].Body.(*dnsmessage.TXTResource).TXT[0] != "exit-a" {
		t.Fatalf("base G1 scoped TXT after Recovery move = rcode %v answers %v, want exit-a", msg.RCode, msg.Answers)
	}

	deadline := time.Now().Add(2 * time.Second)
	for (fwdDialer.closedCount("exit-a") < 2 || fwdDialer.open.Load() != 2) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if fwdDialer.closedCount("exit-a") != 2 || fwdDialer.open.Load() != 2 {
		t.Fatalf("departed backup upstreams did not close cleanly: closed=%d open=%d, want 2 and 2",
			fwdDialer.closedCount("exit-a"), fwdDialer.open.Load())
	}
}

// Regressions for Round 2 Findings #1 and #2:
//  1. An unrelated IP rule `1.1.1.1/32 -> exit-b` must NOT cause `domain:fixed.test -> exit-b` to
//     lose its FlowOwnerFixed egress pinning or fall back to exit-default.
//  2. With the real outbound.Manager, advancing routeGeneration past exit-b's TagIncarnation via
//     unrelated G1 switches must NOT produce conflicting OwnerGenerations between dial-time
//     LookupForIPContext and proxy/dns A queries (zero ErrStaleContext / SERVFAIL).
func TestF5FixedExitIgnoresUnrelatedIPRuleAndSharesIncarnationGeneration(t *testing.T) {
	defaultDest := net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)
	mgr, err := proxyman_outbound.New(context.Background(), &proxyman.OutboundConfig{})
	common.Must(err)
	for _, tag := range []string{"exit-default", "exit-a", "exit-b", "elarni-block"} {
		common.Must(mgr.AddHandler(context.Background(), f5ProxyStubHandler{tag: tag}))
	}
	incB, ok := mgr.TagIncarnation("exit-b")
	if !ok || incB == 0 {
		t.Fatalf("TagIncarnation(exit-b) = (%d, %v), want >0", incB, ok)
	}

	dohDisp := newF5ProxyDoHDispatcher()
	instance, err := core.New(&core.Config{})
	common.Must(err)
	common.Must(instance.AddFeature(dohDisp))
	common.Must(instance.AddFeature(mgr))
	rootDNS, err := appdns.New(context.WithValue(context.Background(), core.XrayKey(1), instance), &appdns.Config{
		QueryStrategy: appdns.QueryStrategy_USE_IP,
		Tag:           "dns-own",
		NameServer: []*appdns.NameServer{{
			Address: &net.Endpoint{
				Network: net.Network_TCP,
				Address: net.NewIPOrDomain(net.DomainAddress("h2c://192.0.2.53:443/dns-query")),
				Port:    443,
			},
		}},
	})
	common.Must(err)
	common.Must(rootDNS.Start())
	t.Cleanup(func() { _ = rootDNS.Close() })

	r := new(router.Router)
	common.Must(r.Init(context.Background(), &router.Config{
		DomainStrategy: router.Config_AsIs,
		BalancingRule:  []*router.BalancingRule{{Tag: "g1", OutboundSelector: []string{"exit-a", "exit-b"}}},
		Rule: []*router.RoutingRule{
			{
				Ip:        common.Must2(geodata.ParseIPRules([]string{"1.1.1.1/32"})),
				TargetTag: &router.RoutingRule_Tag{Tag: "exit-b"},
			},
			{
				Domain:    []*geodata.DomainRule{common.Must2(geodata.ParseDomainRule("domain:g1.test", geodata.Domain_Domain))},
				TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: "g1"},
			},
			{
				Domain:    []*geodata.DomainRule{common.Must2(geodata.ParseDomainRule("domain:fixed.test", geodata.Domain_Domain))},
				TargetTag: &router.RoutingRule_Tag{Tag: "exit-b"},
			},
		},
	}, rootDNS, mgr, nil))
	common.Must2(r.InstallPolicyGroups(router.PolicyConfig{
		Revision: 1,
		BlockTag: "elarni-block",
		Groups:   []router.PolicyGroupConfig{{Balancer: "g1", Member: "exit-a", Members: []string{"exit-a", "exit-b"}}},
	}))

	// Advance routeGeneration well past exit-b's TagIncarnation via unrelated G1 switches.
	for i := 0; i < 4; i++ {
		member := "exit-b"
		if i%2 == 1 {
			member = "exit-a"
		}
		common.Must2(r.SelectPolicyGroup("g1", member))
	}
	if r.RouteGeneration() <= incB {
		t.Fatalf("RouteGeneration = %d, expected > TagIncarnation(exit-b) = %d", r.RouteGeneration(), incB)
	}

	h := &Handler{
		client:   rootDNS,
		router:   r,
		handlers: mgr,
		pinner:   r,
		timeout:  time.Minute,
	}

	// 1. Perform a fixed-exit dial-time LookupForIPContext for exit-b.
	dialBaseCtx := internet.ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) {
		return rootDNS, mgr
	})
	fixedDialCtx := r.Pin(dialBaseCtx)
	fixedDialCtx = routing.ContextWithFlowOwner(fixedDialCtx, routing.FlowOwnerKey{Role: routing.FlowOwnerFixed})
	fixedDialCtx = session.ContextWithOutbounds(fixedDialCtx, []*session.Outbound{{Tag: "exit-b"}})
	ips, err := internet.LookupForIPContext(fixedDialCtx, "fixed.test", internet.DomainStrategy_USE_IP4, nil)
	if err != nil || len(ips) != 1 || ips[0].String() != "10.2.0.2" {
		t.Fatalf("fixed dial-time LookupForIPContext = %v (%v), want 10.2.0.2", ips, err)
	}

	// 2. Immediately follow with a proxy/dns A query for fixed.test (with unrelated 1.1.1.1/32 -> exit-b present).
	// Must share the exact TagIncarnation generation, return 10.2.0.2 (never ErrStaleContext/SERVFAIL),
	// and never dial exit-default.
	fwdDialer := newF5ForwardDialer()
	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	replies := make(capturedWrites, 16)
	baseCtx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: defaultDest}})
	baseCtx = session.ContextWithInbound(baseCtx, &session.Inbound{Tag: "tun"})
	done := make(chan error, 1)
	go func() {
		done <- h.Process(r.Pin(baseCtx), &transport.Link{Reader: reader, Writer: replies}, fwdDialer)
	}()
	t.Cleanup(func() {
		_ = writer.Close()
		<-done
	})

	key, useCtx := h.dnsContextFor(r.Repin(baseCtx), "tun", "fixed.test.")
	if !useCtx || key.Owner.Role != routing.FlowOwnerFixed || key.Member != "exit-b" || key.OwnerGeneration != incB {
		t.Fatalf("fixed.test dnsContextFor = (%+v, %v), want FlowOwnerFixed member=exit-b gen=%d", key, useCtx, incB)
	}
	if msg := askDomain(t, writer, replies, 1, "fixed.test.", dnsmessage.TypeA); msg.RCode != dnsmessage.RCodeSuccess ||
		len(msg.Answers) != 1 || net.IP(msg.Answers[0].Body.(*dnsmessage.AResource).A[:]).String() != "10.2.0.2" {
		t.Fatalf("proxy/dns fixed.test A = rcode %v answers %v, want 10.2.0.2", msg.RCode, msg.Answers)
	}
	if dohDisp.dialCount("exit-default") != 0 {
		t.Fatalf("fixed.test leaked dials to exit-default: %d", dohDisp.dialCount("exit-default"))
	}
}

func TestRuleMatchesQueryTypeRanges(t *testing.T) {
	rules, err := buildRules(&Config{Rule: []*DNSRuleConfig{{
		QType:       []int32{1},
		QTypeRanges: &net.PortList{Range: []*net.PortRange{{From: 5, To: 6}, {From: 64, To: 65535}}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	for qType, want := range map[uint16]bool{0: false, 1: true, 2: false, 5: true, 6: true, 7: false, 63: false, 64: true, 65535: true} {
		if got := rules[0].Apply(qType, "a.example."); got != want {
			t.Errorf("type %d matches: %v", qType, got)
		}
	}
}
