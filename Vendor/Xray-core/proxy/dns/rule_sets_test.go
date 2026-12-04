package dns

import (
	"context"
	"encoding/binary"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
	"golang.org/x/net/dns/dnsmessage"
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
			u.pending = map[uint16]time.Time{1: scopedNow().Add(scopedQueryTimeout)}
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
