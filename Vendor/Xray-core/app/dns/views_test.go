package dns

import (
	"context"
	"encoding/binary"
	go_errors "errors"
	"fmt"
	"io"
	gonet "net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns/fakedns"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/pipe"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"
)

// Elarni: a core that holds the rules of several tunnels holds a DNS for each (views.go). These
// tests hold two with the same name server address, as two servers' tunnels have: what the
// name server answers depends on the rule set its query was sent under, as it does when the two
// sets send the query by different paths.

// setFlows is the dispatcher of the core: it notes the rule set each query was sent under, and
// answers a query sent under the set "other" with another address.
type setFlows struct {
	mu    sync.Mutex
	sent  map[string]int
	ctxs  map[string]context.Context
	ended chan string
}

func (*setFlows) Type() interface{} { return routing.DispatcherType() }
func (*setFlows) Start() error      { return nil }
func (*setFlows) Close() error      { return nil }
func (*setFlows) DispatchLink(context.Context, net.Destination, *transport.Link) error {
	return nil
}

func (f *setFlows) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	set, bound := routing.RuleSetFromContext(ctx)
	if !bound {
		set = "not bound"
	}
	f.mu.Lock()
	if f.ctxs == nil {
		f.ctxs = map[string]context.Context{}
	}
	f.ctxs[set] = ctx
	f.mu.Unlock()
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	go func() {
		defer func() { f.ended <- set }()
		for {
			mb, err := upReader.ReadMultiBuffer()
			if err != nil {
				return
			}
			for _, b := range mb {
				f.mu.Lock()
				f.sent[set]++
				f.mu.Unlock()
				address := [4]byte{10, 0, 0, 1}
				if set == "other" {
					address = [4]byte{192, 0, 2, 1}
				}
				reply := buf.New()
				reply.Write(answerWith(b.Bytes(), address))
				reply.UDP = &dest
				downWriter.WriteMultiBuffer(buf.MultiBuffer{reply})
			}
			buf.ReleaseMulti(mb)
		}
	}()
	return &transport.Link{Reader: downReader, Writer: upWriter}, nil
}

func (f *setFlows) queries(set string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sent[set]
}

func answerWith(query []byte, address [4]byte) []byte {
	var msg dnsmessage.Message
	common.Must(msg.Unpack(query))
	msg.Response = true
	msg.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.AResource{A: address},
	}}
	answer, err := msg.Pack()
	common.Must(err)
	return answer
}

func viewConfig(tag, pinned, address string) *Config {
	name, err := geodata.ParseDomainRule("full:"+pinned, geodata.Domain_Full)
	common.Must(err)
	return &Config{
		QueryStrategy: QueryStrategy_USE_IP4,
		Tag:           tag,
		NameServer: []*NameServer{{Address: &net.Endpoint{
			Network: net.Network_UDP, Address: net.NewIPOrDomain(net.ParseAddress("192.0.2.53")), Port: 53,
		}}},
		StaticHosts: []*Config_HostMapping{{Domain: name, Ip: [][]byte{net.ParseIP(address).To4()}}},
	}
}

type twoViews struct {
	flows       *setFlows
	own, other  *DNS
	ownOnlyHost string
}

func newTwoViews(t *testing.T) *twoViews {
	t.Helper()
	instance, err := core.New(&core.Config{})
	common.Must(err)
	views := &twoViews{flows: &setFlows{sent: map[string]int{}, ended: make(chan string, 8)}}
	common.Must(instance.AddFeature(views.flows))
	ctx := context.WithValue(context.Background(), core.XrayKey(1), instance)
	views.own, err = New(ctx, viewConfig("dns-own", "own-server.test", "203.0.113.1"))
	common.Must(err)
	views.other, err = views.own.NewView("other", viewConfig("dns-other", "other-server.test", "203.0.113.2"))
	if err != nil {
		t.Fatal(err)
	}
	common.Must(views.own.Start())
	t.Cleanup(func() { views.own.Close() })
	return views
}

func lookup(t *testing.T, client dns.Client, name string) string {
	t.Helper()
	ips, _, err := client.LookupIP(name, dns.IPOption{IPv4Enable: true})
	if err != nil || len(ips) != 1 {
		t.Fatalf("%s resolved to %v (%v)", name, ips, err)
	}
	return ips[0].String()
}

// waitStored waits until the cache that a lookup with key reads holds name (a zero key: the DNS's own cache). A
// lookup gets its answer a moment before the cache does, and one that comes in between asks again.
func waitStored(t *testing.T, client *DNS, key routing.DNSContextKey, name string) {
	t.Helper()
	clients := client.clients
	if key != (routing.DNSContextKey{}) {
		pool := client.contextPool()
		pool.mu.Lock()
		held := pool.active[key]
		pool.mu.Unlock()
		if held == nil {
			t.Fatalf("no DNS context for %+v", key)
		}
		clients = held.clients
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		for _, client := range clients {
			if server, ok := client.server.(CachedNameserver); ok && server.getCacheController().findRecords(Fqdn(name)) != nil {
				return
			}
		}
	}
	t.Fatalf("the answer for %s was not stored", name)
}

func TestEachRuleSetHasADNSOfItsOwn(t *testing.T) {
	views := newTwoViews(t)
	if got := lookup(t, views.own, "site.test"); got != "10.0.0.1" {
		t.Fatalf("the tunnel's own DNS gave %s, its name server answers 10.0.0.1", got)
	}
	if views.flows.queries("") != 1 || views.flows.queries("other") != 0 || views.flows.queries("not bound") != 0 {
		t.Fatalf("the query of the tunnel's own DNS was sent under %v, it goes by the tunnel's own rules", views.flows.sent)
	}
	// Not from the cache of the other: the same name server is another one by another path.
	if got := lookup(t, views.other, "site.test"); got != "192.0.2.1" {
		t.Fatalf("the DNS of the rule set \"other\" gave %s, its name server answers 192.0.2.1", got)
	}
	if views.flows.queries("") != 1 || views.flows.queries("other") != 1 || views.flows.queries("not bound") != 0 {
		t.Fatalf("after the lookup of the rule set \"other\" the queries were sent under %v, one goes by its rules", views.flows.sent)
	}
	// Each keeps what it was answered.
	waitStored(t, views.own, routing.DNSContextKey{}, "site.test")
	waitStored(t, views.other, routing.DNSContextKey{}, "site.test")
	if own, other := lookup(t, views.own, "site.test"), lookup(t, views.other, "site.test"); own != "10.0.0.1" || other != "192.0.2.1" {
		t.Fatalf("asked again they gave %s and %s", own, other)
	}
	if views.flows.queries("") != 1 || views.flows.queries("other") != 1 {
		t.Fatalf("names both had been answered were asked again: %v", views.flows.sent)
	}
	// The records of one are not records of the other: the name of one tunnel's server is pinned
	// for that tunnel alone.
	if !views.own.PinsHost("own-server.test") || views.own.PinsHost("other-server.test") {
		t.Fatal("the tunnel's own DNS records the other rule set's hosts, or not its own")
	}
	if !views.other.PinsHost("other-server.test") || views.other.PinsHost("own-server.test") {
		t.Fatal("the DNS of the rule set \"other\" records the tunnel's own hosts, or not its own")
	}
	if got := views.other.LookupHosts("other-server.test"); len(got) != 1 || got[0].String() != "203.0.113.2" {
		t.Fatalf("the DNS of the rule set \"other\" gives its server's name %v", got)
	}
}

// What the core asks of its DNS as a whole covers every rule set's: a query originated by any
// installed DNS view is recognized as its own by context origin (not by matching an inbound tag,
// so a standby view using a listener's tag cannot bypass the active DNS policy), and all views
// close with the core.
func TestTheDNSOfEveryRuleSetIsPartOfTheCoresDNS(t *testing.T) {
	views := newTwoViews(t)
	lookup(t, views.own, "own.test")
	lookup(t, views.other, "other.test")
	views.flows.mu.Lock()
	ownCtx, otherCtx := views.flows.ctxs[""], views.flows.ctxs["other"]
	views.flows.mu.Unlock()
	if !views.own.IsOwnLink(ownCtx) {
		t.Error("a query originated by the tunnel's own DNS was not taken for the core's own")
	}
	if !views.own.IsOwnLink(otherCtx) {
		t.Error("a query originated by an installed rule set's DNS was not taken for the core's own")
	}
	// A listener inbound that happens to share a tag with a DNS view must never be mistaken for an
	// internal DNS query.
	for _, tag := range []string{"dns-own", "dns-other", "tun"} {
		if views.own.IsOwnLink(session.ContextWithInbound(context.Background(), &session.Inbound{Tag: tag})) {
			t.Errorf("a non-DNS query carrying inbound tag %q was taken for the core's own", tag)
		}
	}
	if views.own.MayUseSystemResolver() {
		t.Error("two rule sets with name servers of their own were said to use the system resolver")
	}
	systems, err := views.own.NewView("system", &Config{QueryStrategy: QueryStrategy_USE_IP4})
	if err != nil {
		t.Fatal(err)
	}
	if !views.own.MayUseSystemResolver() || !systems.MayUseSystemResolver() {
		t.Error("a rule set without name servers uses the system resolver, and the core's DNS did not say so")
	}
	if _, err := views.own.NewView("other", viewConfig("dns-again", "x.test", "203.0.113.3")); err == nil {
		t.Error("a second DNS was made for one rule set")
	}
	if _, err := views.other.NewView("third", viewConfig("dns-third", "x.test", "203.0.113.3")); err == nil {
		t.Error("the DNS of a rule set was given a DNS of its own")
	}
	lookup(t, views.other, "site.test")
	common.Must(views.own.Close())
	ended := map[string]bool{}
	for len(ended) < 2 {
		select {
		case set := <-views.flows.ended:
			ended[set] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("only flows %v ended when the core's DNS closed, want both \"\" and \"other\"", ended)
		}
	}
	if !ended[""] || !ended["other"] {
		t.Fatalf("ended flows %v, want both \"\" and \"other\"", ended)
	}
}

// A name looked up for a server that stands by, to check it while another is in use, is no
// answer an app was given: a connection that names it is not taken for one to that address.
func TestALookupForAServerThatStandsByIsNoAnswerToAnApp(t *testing.T) {
	views := newTwoViews(t)
	address := net.ParseIP("192.0.2.1")
	if got := lookup(t, views.other.Standby(), "standby.test"); got != address.String() {
		t.Fatalf("the lookup for a server that stands by gave %s", got)
	}
	if views.own.Answered("standby.test", address) || views.other.Answered("standby.test", address) {
		t.Fatal("a lookup for a server that stands by was recorded as an answer to an app")
	}
	// The same name asked by an app is recorded, and known under every rule set: the app holds
	// the address whichever is in use when it connects.
	lookup(t, views.other, "standby.test")
	if !views.own.Answered("standby.test", address) || !views.other.Answered("standby.test", address) {
		t.Fatal("an answer to an app was not recorded")
	}
}

// The core tells a rule set's DNS when the server its queries go by changes (dns.PathMover): the
// connections to its name servers made through the server before take no new query, as after a
// change of the network. The DNS of another rule set keeps its own.
func TestADNSToldOfAnotherServerRetiresItsNameServerConnections(t *testing.T) {
	shortPathChangeTimers(t, time.Hour, 20*time.Millisecond)
	own, other := countingRetirer{retired: make(chan time.Duration, 4)}, countingRetirer{retired: make(chan time.Duration, 4)}
	parent := &DNS{clients: []*Client{{server: own}}}
	view := &DNS{clients: []*Client{{server: other}}, parent: parent}
	parent.views = map[string]*DNS{"other": view}
	var told dns.PathMover = view
	told.PathMoved()
	if len(other.retired) != 1 || len(own.retired) != 0 {
		t.Fatalf("the DNS told of another server retired %d times, the tunnel's own %d times", len(other.retired), len(own.retired))
	}
	if grace := <-other.retired; grace != 20*time.Millisecond {
		t.Fatalf("the queries on their way have %v to be answered, as after a change of the network", grace)
	}
	dns.PathMover(parent).PathMoved()
	if len(own.retired) != 1 || len(other.retired) != 0 {
		t.Fatalf("the tunnel's own DNS retired %d times, the other rule set's %d times", len(own.retired), len(other.retired))
	}
}

// A rule set that could not be installed leaves no DNS behind: its name servers' connections end,
// a query from its dropped DNS is no longer the core's own, and its name is free.
func TestTheDNSOfARuleSetThatWasNotInstalledIsDropped(t *testing.T) {
	views := newTwoViews(t)
	lookup(t, views.other, "site.test")
	views.flows.mu.Lock()
	otherCtx := views.flows.ctxs["other"]
	views.flows.mu.Unlock()
	if !views.own.IsOwnLink(otherCtx) {
		t.Fatal("a query from the DNS of an installed rule set is not the core's own")
	}
	views.own.DropView("other")
	select {
	case set := <-views.flows.ended:
		if set != "other" {
			t.Fatalf("the flow of the rule set %q ended, the one open was of \"other\"", set)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the name server flow of the dropped DNS stayed open")
	}
	if views.own.IsOwnLink(otherCtx) {
		t.Error("a query from the dropped DNS was still taken for the core's own")
	}
	if _, err := views.own.NewView("other", viewConfig("dns-other", "other-server.test", "203.0.113.2")); err != nil {
		t.Errorf("the name of the dropped DNS is not free: %v", err)
	}
	views.own.DropView("missing")
}

// A DNS that gives fake addresses takes them from the tunnel's FakeDNS. A tunnel that has none
// cannot hold a rule set with such a DNS: it would have nothing to answer with.
func TestARuleSetWhoseDNSGivesFakeAddressesNeedsTheFakeDNSOfTheTunnel(t *testing.T) {
	views := newTwoViews(t)
	config := viewConfig("dns-fake", "fake-server.test", "203.0.113.3")
	config.NameServer = append(config.NameServer, &NameServer{Address: &net.Endpoint{
		Network: net.Network_UDP, Address: net.NewIPOrDomain(net.DomainAddress("fakedns")), Port: 53,
	}})
	if _, err := views.own.NewView("fake", config); err == nil {
		t.Fatal("a tunnel without FakeDNS took a rule set whose DNS gives fake addresses")
	}
	if views.own.IsOwnLink(session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "dns-fake"})) {
		t.Error("the DNS that was refused is still the core's")
	}
}

// controlledDNSAnswer models per-exit DNS answers: positive A, NXDOMAIN, NODATA empty, or CNAME+A.
type controlledDNSAnswer struct {
	ip    [4]byte
	rCode dnsmessage.RCode
	empty bool
	cname string
}

func packControlledAnswer(query []byte, ans controlledDNSAnswer) []byte {
	var msg dnsmessage.Message
	common.Must(msg.Unpack(query))
	q := msg.Questions[0]
	msg.Response = true
	msg.RecursionAvailable = true
	msg.RCode = ans.rCode
	msg.Additionals = nil
	if ans.rCode != dnsmessage.RCodeSuccess || ans.empty {
		out, err := msg.Pack()
		common.Must(err)
		return out
	}
	targetName := q.Name
	if ans.cname != "" {
		cnameTarget := dnsmessage.MustNewName(ans.cname)
		msg.Answers = append(msg.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.CNAMEResource{CNAME: cnameTarget},
		})
		targetName = cnameTarget
	}
	if q.Type == dnsmessage.TypeA {
		msg.Answers = append(msg.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: targetName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: ans.ip},
		})
	}
	out, err := msg.Pack()
	common.Must(err)
	return out
}

// f5TestDispatcher simulates controlled exits for UDP, TCP, and h2c DoH resolvers. Each dial
// records its forced outbound tag (exit), logical owner, DNSContextKey, and query count.
type f5TestDispatcher struct {
	mu       sync.Mutex
	dials    map[string]int
	queries  map[string]int
	ctxs     []context.Context
	answers  func(exit, qname string) controlledDNSAnswer
	onDial   func(exit string)
	onQuery  func(exit, qname string)
	openConn atomic.Int64
}

func newF5TestDispatcher(answers func(exit, qname string) controlledDNSAnswer) *f5TestDispatcher {
	return &f5TestDispatcher{
		dials:   make(map[string]int),
		queries: make(map[string]int),
		answers: answers,
	}
}

func (*f5TestDispatcher) Type() interface{} { return routing.DispatcherType() }
func (*f5TestDispatcher) Start() error      { return nil }
func (*f5TestDispatcher) Close() error      { return nil }
func (*f5TestDispatcher) DispatchLink(context.Context, net.Destination, *transport.Link) error {
	return nil
}

func (d *f5TestDispatcher) exitOf(ctx context.Context) string {
	if forced := session.GetForcedOutboundTagFromContext(ctx); forced != "" {
		return forced
	}
	if set, bound := routing.RuleSetFromContext(ctx); bound && set != "" {
		return "default-" + set
	}
	return "default"
}

func (d *f5TestDispatcher) dialCount(exit string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.dials[exit]
}

func (d *f5TestDispatcher) queryCount(exit string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.queries[exit]
}

func (d *f5TestDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	exit := d.exitOf(ctx)
	d.mu.Lock()
	d.dials[exit]++
	d.ctxs = append(d.ctxs, ctx)
	d.mu.Unlock()
	if d.onDial != nil {
		d.onDial(exit)
	}

	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	d.openConn.Add(1)

	switch {
	case dest.Network == net.Network_UDP:
		go func() {
			defer d.openConn.Add(-1)
			defer common.Close(downWriter)
			for {
				mb, err := upReader.ReadMultiBuffer()
				if err != nil {
					return
				}
				for _, b := range mb {
					raw := append([]byte(nil), b.Bytes()...)
					var msg dnsmessage.Message
					if msg.Unpack(raw) == nil && len(msg.Questions) == 1 {
						qname := msg.Questions[0].Name.String()
						d.mu.Lock()
						d.queries[exit]++
						d.mu.Unlock()
						respond := func() {
							if d.onQuery != nil {
								d.onQuery(exit, qname)
							}
							reply := buf.New()
							reply.Write(packControlledAnswer(raw, d.answers(exit, qname)))
							reply.UDP = &dest
							if werr := downWriter.WriteMultiBuffer(buf.MultiBuffer{reply}); werr != nil {
								reply.Release()
							}
						}
						if d.onQuery != nil {
							go respond()
						} else {
							respond()
						}
					}
				}
				buf.ReleaseMulti(mb)
			}
		}()
	case dest.Port == 443:
		// h2c DoH over the dispatched transport link.
		far := cnc.NewConnection(
			cnc.ConnectionInputMulti(downWriter),
			cnc.ConnectionOutputMulti(upReader),
			cnc.ConnectionOnClose(downWriter),
		)
		go func() {
			defer d.openConn.Add(-1)
			defer far.Close()
			(&http2.Server{}).ServeConn(far, &http2.ServeConnOpts{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					query, _ := io.ReadAll(r.Body)
					var msg dnsmessage.Message
					if msg.Unpack(query) != nil || len(msg.Questions) != 1 {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					qname := msg.Questions[0].Name.String()
					d.mu.Lock()
					d.queries[exit]++
					d.mu.Unlock()
					if d.onQuery != nil {
						d.onQuery(exit, qname)
					}
					w.Header().Set("Content-Type", "application/dns-message")
					_, _ = w.Write(packControlledAnswer(query, d.answers(exit, qname)))
				}),
			})
		}()
	default:
		// DNS over TCP (RFC 7766) with 2-byte length prefix.
		far := cnc.NewConnection(
			cnc.ConnectionInputMulti(downWriter),
			cnc.ConnectionOutputMulti(upReader),
			cnc.ConnectionOnClose(downWriter),
		)
		go func() {
			defer d.openConn.Add(-1)
			defer far.Close()
			var wmu sync.Mutex
			for {
				var lenBuf [2]byte
				if _, err := io.ReadFull(far, lenBuf[:]); err != nil {
					return
				}
				n := binary.BigEndian.Uint16(lenBuf[:])
				query := make([]byte, n)
				if _, err := io.ReadFull(far, query); err != nil {
					return
				}
				var msg dnsmessage.Message
				if msg.Unpack(query) != nil || len(msg.Questions) != 1 {
					return
				}
				qname := msg.Questions[0].Name.String()
				d.mu.Lock()
				d.queries[exit]++
				d.mu.Unlock()
				respond := func() {
					if d.onQuery != nil {
						d.onQuery(exit, qname)
					}
					ans := packControlledAnswer(query, d.answers(exit, qname))
					var outLen [2]byte
					binary.BigEndian.PutUint16(outLen[:], uint16(len(ans)))
					wmu.Lock()
					_, _ = far.Write(append(outLen[:], ans...))
					wmu.Unlock()
				}
				if d.onQuery != nil {
					go respond()
				} else {
					respond()
				}
			}
		}()
	}
	return &transport.Link{Reader: downReader, Writer: upWriter}, nil
}

func makeF5DNSConfig(tag, serverAddr string, withFakeDNS bool) *Config {
	aliasRule, err := geodata.ParseDomainRule("full:host-alias.test", geodata.Domain_Full)
	common.Must(err)
	servers := make([]*NameServer, 0, 2)
	if withFakeDNS {
		servers = append(servers, &NameServer{Address: &net.Endpoint{
			Network: net.Network_UDP, Address: net.NewIPOrDomain(net.DomainAddress("fakedns")), Port: 53,
		}})
	}
	var ep *net.Endpoint
	if gonet.ParseIP(serverAddr) != nil {
		ep = &net.Endpoint{Network: net.Network_UDP, Address: net.NewIPOrDomain(net.ParseAddress(serverAddr)), Port: 53}
	} else {
		ep = &net.Endpoint{Network: net.Network_TCP, Address: net.NewIPOrDomain(net.DomainAddress(serverAddr)), Port: 443}
	}
	servers = append(servers, &NameServer{Address: ep})
	return &Config{
		QueryStrategy: QueryStrategy_USE_IP4,
		Tag:           tag,
		NameServer:    servers,
		StaticHosts: []*Config_HostMapping{{
			Domain:        aliasRule,
			ProxiedDomain: "host-target.test",
		}},
	}
}

func f5LookupIP(t *testing.T, client *DNS, key routing.DNSContextKey, domain string, fakeEnable bool) string {
	t.Helper()
	ctx := routing.ContextWithDNSContext(context.Background(), key)
	ips, _, err := client.LookupIPContext(ctx, domain, dns.IPOption{IPv4Enable: true, FakeEnable: fakeEnable})
	if err != nil || len(ips) != 1 {
		t.Fatalf("LookupIPContext(%+v, %s) = %v, %v", key, domain, ips, err)
	}
	return ips[0].String()
}

// Elarni F5 (PR 20): isolates positive answers, negative (NXDOMAIN & NODATA) caches, CNAME chains,
// static-host aliases, and UDP/DoH/TCP resolver transports by compact F5 DNSContextKey across
// policy switches, network changes, and Recovery vs policy-only sessions while preserving a single
// shared FakeDNS pool and failing closed on active context-cap exhaustion.
func TestF5DNSContextIsolationUDPAndDoH(t *testing.T) {
	shortPathChangeTimers(t, 50*time.Millisecond, 200*time.Millisecond)

	answersFor := func(exit, qname string) controlledDNSAnswer {
		switch exit {
		case "exit-a":
			switch qname {
			case "shared.test.":
				return controlledDNSAnswer{ip: [4]byte{10, 1, 0, 1}}
			case "neg.test.":
				return controlledDNSAnswer{rCode: dnsmessage.RCodeNameError}
			case "nodata.test.":
				return controlledDNSAnswer{empty: true}
			case "cname.test.":
				return controlledDNSAnswer{cname: "edge-a.cdn.test.", ip: [4]byte{10, 1, 0, 99}}
			case "host-target.test.":
				return controlledDNSAnswer{ip: [4]byte{10, 1, 0, 55}}
			}
		case "exit-b":
			switch qname {
			case "shared.test.":
				return controlledDNSAnswer{ip: [4]byte{10, 2, 0, 2}}
			case "neg.test.":
				return controlledDNSAnswer{ip: [4]byte{10, 2, 0, 3}}
			case "nodata.test.":
				return controlledDNSAnswer{ip: [4]byte{10, 2, 0, 4}}
			case "cname.test.":
				return controlledDNSAnswer{cname: "edge-b.cdn.test.", ip: [4]byte{10, 2, 0, 99}}
			case "host-target.test.":
				return controlledDNSAnswer{ip: [4]byte{10, 2, 0, 55}}
			}
		case "exit-g2":
			switch qname {
			case "shared.test.":
				return controlledDNSAnswer{ip: [4]byte{10, 9, 0, 2}}
			case "neg.test.":
				return controlledDNSAnswer{rCode: dnsmessage.RCodeNameError}
			case "cname.test.":
				return controlledDNSAnswer{cname: "edge-g2.cdn.test.", ip: [4]byte{10, 9, 0, 99}}
			}
		default:
			switch qname {
			case "shared.test.":
				return controlledDNSAnswer{ip: [4]byte{10, 8, 0, 1}}
			case "cname.test.":
				return controlledDNSAnswer{cname: "edge-def.cdn.test.", ip: [4]byte{10, 8, 0, 99}}
			}
		}
		return controlledDNSAnswer{ip: [4]byte{192, 0, 2, 250}}
	}

	for _, mode := range []struct {
		name         string
		serverAddr   string
		withRecovery bool
	}{
		{"udp_policy_only", "192.0.2.53", false},
		{"udp_with_recovery", "192.0.2.53", true},
		{"doh_policy_only", "h2c://192.0.2.53:443/dns-query", false},
		{"doh_with_recovery", "h2c://192.0.2.53:443/dns-query", true},
		{"tcp_policy_only", "tcp://192.0.2.53:53", false},
	} {
		t.Run(mode.name, func(t *testing.T) {
			instance, err := core.New(&core.Config{})
			common.Must(err)
			disp := newF5TestDispatcher(answersFor)
			common.Must(instance.AddFeature(disp))
			fakeHolder, err := fakedns.NewFakeDNSHolder()
			common.Must(err)
			common.Must(instance.AddFeature(fakeHolder))

			ctx := context.WithValue(context.Background(), core.XrayKey(1), instance)
			root, err := New(ctx, makeF5DNSConfig("dns-own", mode.serverAddr, true))
			common.Must(err)
			activeView := root
			ruleSet := ""
			if mode.withRecovery {
				activeView, err = root.NewView("backup", makeF5DNSConfig("dns-backup", mode.serverAddr, true))
				common.Must(err)
				ruleSet = "backup"
			}
			common.Must(root.Start())
			t.Cleanup(func() { _ = root.Close() })

			netGen := internet.PathGeneration()
			defaultKey := routing.DNSContextKey{
				View: ruleSet, RuleSet: ruleSet,
				Owner:             routing.FlowOwnerKey{Role: routing.FlowOwnerRecovery, Balancer: "proxy"},
				Member:            "default",
				OwnerGeneration:   1,
				NetworkGeneration: netGen,
			}
			g2Key := routing.DNSContextKey{
				View: ruleSet, RuleSet: ruleSet,
				Owner:             routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: "g2"},
				Member:            "exit-g2",
				OwnerGeneration:   1,
				NetworkGeneration: netGen,
			}
			g1Key := func(member string, gen uint64) routing.DNSContextKey {
				return routing.DNSContextKey{
					View: ruleSet, RuleSet: ruleSet,
					Owner:             routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: "g1"},
					Member:            member,
					OwnerGeneration:   gen,
					NetworkGeneration: netGen,
				}
			}

			// Warm default and G2 caches & connections.
			if got := f5LookupIP(t, activeView, defaultKey, "shared.test", false); got != "10.8.0.1" {
				t.Fatalf("default shared.test = %s, want 10.8.0.1", got)
			}
			if got := f5LookupIP(t, activeView, g2Key, "shared.test", false); got != "10.9.0.2" {
				t.Fatalf("g2 shared.test = %s, want 10.9.0.2", got)
			}
			if got := f5LookupIP(t, activeView, g2Key, "cname.test", false); got != "10.9.0.99" {
				t.Fatalf("g2 cname.test = %s, want 10.9.0.99", got)
			}
			// G2 caches NXDOMAIN for neg.test.
			_, _, negErr := activeView.LookupIPContext(routing.ContextWithDNSContext(context.Background(), g2Key), "neg.test", dns.IPOption{IPv4Enable: true})
			if dns.RCodeFromError(negErr) != uint16(dnsmessage.RCodeNameError) {
				t.Fatalf("g2 neg.test err = %v, want NXDOMAIN", negErr)
			}

			defExit := "default"
			if mode.withRecovery {
				defExit = "default-backup"
			}
			defDialsBefore := disp.dialCount(defExit)
			defQueriesBefore := disp.queryCount(defExit)
			g2DialsBefore := disp.dialCount("exit-g2")
			g2QueriesBefore := disp.queryCount("exit-g2")

			// Switch G1 five times (gens 1..6) alternating exit-a and exit-b.
			for sw := uint64(1); sw <= 6; sw++ {
				member := "exit-a"
				wantShared, wantCNAME, wantAlias := "10.1.0.1", "10.1.0.99", "10.1.0.55"
				if sw%2 == 0 {
					member = "exit-b"
					wantShared, wantCNAME, wantAlias = "10.2.0.2", "10.2.0.99", "10.2.0.55"
				}
				k := g1Key(member, sw)
				if got := f5LookupIP(t, activeView, k, "shared.test", false); got != wantShared {
					t.Fatalf("switch %d (%s): shared.test = %s, want %s", sw, member, got, wantShared)
				}
				if got := f5LookupIP(t, activeView, k, "cname.test", false); got != wantCNAME {
					t.Fatalf("switch %d (%s): cname.test = %s, want %s", sw, member, got, wantCNAME)
				}
				if got := f5LookupIP(t, activeView, k, "host-alias.test", false); got != wantAlias {
					t.Fatalf("switch %d (%s): host-alias.test = %s, want %s", sw, member, got, wantAlias)
				}
				// Verify negative caches (NXDOMAIN and NODATA) never leak across G1 switches.
				negIPs, _, errNeg := activeView.LookupIPContext(routing.ContextWithDNSContext(context.Background(), k), "neg.test", dns.IPOption{IPv4Enable: true})
				nodataIPs, _, errNodata := activeView.LookupIPContext(routing.ContextWithDNSContext(context.Background(), k), "nodata.test", dns.IPOption{IPv4Enable: true})
				if sw%2 == 1 {
					if dns.RCodeFromError(errNeg) != uint16(dnsmessage.RCodeNameError) {
						t.Fatalf("switch %d (%s): neg.test err = %v, want NXDOMAIN", sw, member, errNeg)
					}
					if !go_errors.Is(errNodata, dns.ErrEmptyResponse) {
						t.Fatalf("switch %d (%s): nodata.test err = %v, want ErrEmptyResponse", sw, member, errNodata)
					}
				} else {
					if errNeg != nil || len(negIPs) != 1 || negIPs[0].String() != "10.2.0.3" {
						t.Fatalf("switch %d (%s): neg.test = %v (%v), want 10.2.0.3 (stale NXDOMAIN leaked)", sw, member, negIPs, errNeg)
					}
					if errNodata != nil || len(nodataIPs) != 1 || nodataIPs[0].String() != "10.2.0.4" {
						t.Fatalf("switch %d (%s): nodata.test = %v (%v), want 10.2.0.4 (stale NODATA leaked)", sw, member, nodataIPs, errNodata)
					}
				}
			}

			// G2 and default MUST remain cached and untouched (zero evictions, zero extra dials/queries).
			waitStored(t, activeView, defaultKey, "shared.test")
			waitStored(t, activeView, g2Key, "shared.test")
			if got := f5LookupIP(t, activeView, defaultKey, "shared.test", false); got != "10.8.0.1" {
				t.Fatalf("default after 5 G1 switches = %s", got)
			}
			if got := f5LookupIP(t, activeView, g2Key, "shared.test", false); got != "10.9.0.2" {
				t.Fatalf("g2 after 5 G1 switches = %s", got)
			}
			if disp.dialCount(defExit) != defDialsBefore || disp.queryCount(defExit) != defQueriesBefore {
				t.Fatalf("default was disturbed by G1 switches: dials %d->%d, queries %d->%d",
					defDialsBefore, disp.dialCount(defExit), defQueriesBefore, disp.queryCount(defExit))
			}
			if disp.dialCount("exit-g2") != g2DialsBefore || disp.queryCount("exit-g2") != g2QueriesBefore {
				t.Fatalf("g2 was disturbed by G1 switches: dials %d->%d, queries %d->%d",
					g2DialsBefore, disp.dialCount("exit-g2"), g2QueriesBefore, disp.queryCount("exit-g2"))
			}

			// DoH & UDP must never reuse connections across G1 switches (3 visits to exit-a + 3 to exit-b).
			if mode.serverAddr != "tcp://192.0.2.53:53" {
				if disp.dialCount("exit-a") != 3 || disp.dialCount("exit-b") != 3 {
					t.Fatalf("expected fresh isolated transport per G1 switch: exit-a dials=%d exit-b dials=%d, want 3 and 3",
						disp.dialCount("exit-a"), disp.dialCount("exit-b"))
				}
			}

			// Active contexts must stay tightly bounded to 3 (default, G2, G1-latest) with 0 retiring.
			if active, retiring := root.ActiveContextCount(), root.RetiringContextCount(); active != 3 || retiring != 0 {
				t.Fatalf("context counts after 5 G1 switches: active=%d retiring=%d, want 3 and 0", active, retiring)
			}

			// Single shared FakeDNS pool across all owners and views.
			fakeDef := f5LookupIP(t, activeView, defaultKey, "fake-shared.test", true)
			fakeG1 := f5LookupIP(t, activeView, g1Key("exit-b", 6), "fake-shared.test", true)
			fakeG2 := f5LookupIP(t, activeView, g2Key, "fake-shared.test", true)
			if fakeDef != fakeG1 || fakeG1 != fakeG2 {
				t.Fatalf("FakeDNS pool diverged across owners: default=%s g1=%s g2=%s", fakeDef, fakeG1, fakeG2)
			}
			if mode.withRecovery {
				fakeRoot := f5LookupIP(t, root, routing.DNSContextKey{
					Owner: routing.FlowOwnerKey{Role: routing.FlowOwnerRecovery}, OwnerGeneration: 1, NetworkGeneration: netGen,
				}, "fake-shared.test", true)
				if fakeRoot != fakeDef {
					t.Fatalf("FakeDNS pool diverged across views: root=%s backup=%s", fakeRoot, fakeDef)
				}
			}

			// Every internal query originated by isolated contexts must be recognized by IsOwnLink.
			disp.mu.Lock()
			ctxsCopy := append([]context.Context(nil), disp.ctxs...)
			disp.mu.Unlock()
			for i, dctx := range ctxsCopy {
				if !root.IsOwnLink(dctx) {
					t.Fatalf("dispatched query %d was not recognized by root.IsOwnLink", i)
				}
			}

			// Stale generation lookup must fail closed and never demote G1 gen 6.
			_, _, staleErr := activeView.LookupIPContext(routing.ContextWithDNSContext(context.Background(), g1Key("exit-a", 1)), "shared.test", dns.IPOption{IPv4Enable: true})
			if !go_errors.Is(staleErr, dns.ErrStaleContext) {
				t.Fatalf("stale G1 gen 1 lookup got %v, want ErrStaleContext", staleErr)
			}
			if got := f5LookupIP(t, activeView, g1Key("exit-b", 6), "shared.test", false); got != "10.2.0.2" {
				t.Fatalf("G1 gen 6 corrupted after stale lookup: %s", got)
			}

			// Standby isolated lookup must not record into given (Answered).
			standbyAddr := net.ParseIP("10.2.0.2")
			if ips, _, err := activeView.Standby().(dns.ContextClient).LookupIPContext(
				routing.ContextWithDNSContext(context.Background(), g1Key("exit-b", 6)),
				"standby-only.test", dns.IPOption{IPv4Enable: true},
			); err != nil || len(ips) != 1 {
				t.Fatalf("standby LookupIPContext = %v (%v)", ips, err)
			} else if root.Answered("standby-only.test", ips[0]) {
				t.Fatal("standby isolated lookup polluted Answered")
			}
			if !root.Answered("shared.test", standbyAddr) {
				t.Fatal("non-standby isolated lookup was not recorded in Answered")
			}

			// Network generation change retires prior-network contexts and forces fresh lookups.
			internet.SocketPathChanged()
			nextNetGen := internet.PathGeneration()
			if nextNetGen <= netGen {
				t.Fatalf("SocketPathChanged did not advance PathGeneration (%d -> %d)", netGen, nextNetGen)
			}
			g2NextNet := g2Key
			g2NextNet.NetworkGeneration = nextNetGen
			if got := f5LookupIP(t, activeView, g2NextNet, "shared.test", false); got != "10.9.0.2" {
				t.Fatalf("g2 after network change = %s", got)
			}
			if disp.queryCount("exit-g2") <= g2QueriesBefore {
				t.Fatal("networkGeneration change reused stale previous-network cache")
			}
		})
	}
}

// Elarni F5 (PR 20): exhausting the active DNS context cap fails closed with ErrContextLimitExceeded,
// never reusing or evicting another active owner's context, while same-owner switches still succeed.
func TestF5DNSContextCapFailsClosedWithoutReusingOtherOwners(t *testing.T) {
	instance, err := core.New(&core.Config{})
	common.Must(err)
	disp := newF5TestDispatcher(func(exit, _ string) controlledDNSAnswer {
		switch exit {
		case "exit-g1-a":
			return controlledDNSAnswer{ip: [4]byte{10, 10, 0, 1}}
		case "exit-g1-b":
			return controlledDNSAnswer{ip: [4]byte{10, 10, 0, 2}}
		case "exit-g2":
			return controlledDNSAnswer{ip: [4]byte{10, 20, 0, 1}}
		default:
			return controlledDNSAnswer{ip: [4]byte{10, 30, 0, 1}}
		}
	})
	common.Must(instance.AddFeature(disp))
	ctx := context.WithValue(context.Background(), core.XrayKey(1), instance)
	root, err := New(ctx, makeF5DNSConfig("dns-cap", "h2c://192.0.2.53:443/dns-query", false))
	common.Must(err)
	root.SetMaxContexts(2)
	common.Must(root.Start())
	t.Cleanup(func() { _ = root.Close() })

	netGen := internet.PathGeneration()
	k1 := routing.DNSContextKey{Owner: routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: "g1"}, Member: "exit-g1-a", OwnerGeneration: 1, NetworkGeneration: netGen}
	k2 := routing.DNSContextKey{Owner: routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: "g2"}, Member: "exit-g2", OwnerGeneration: 1, NetworkGeneration: netGen}
	k3 := routing.DNSContextKey{Owner: routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: "g3"}, Member: "exit-g3", OwnerGeneration: 1, NetworkGeneration: netGen}

	if got := f5LookupIP(t, root, k1, "site.test", false); got != "10.10.0.1" {
		t.Fatalf("g1 = %s", got)
	}
	if got := f5LookupIP(t, root, k2, "site.test", false); got != "10.20.0.1" {
		t.Fatalf("g2 = %s", got)
	}

	// 3rd distinct owner exceeds cap=2: must fail closed and never dial or reuse g1/g2.
	_, _, err = root.LookupIPContext(routing.ContextWithDNSContext(context.Background(), k3), "site.test", dns.IPOption{IPv4Enable: true})
	if !go_errors.Is(err, dns.ErrContextLimitExceeded) {
		t.Fatalf("g3 over cap got %v, want ErrContextLimitExceeded", err)
	}
	if disp.dialCount("exit-g3") != 0 {
		t.Fatalf("g3 dialed despite cap exhaustion: %d", disp.dialCount("exit-g3"))
	}

	// Switching existing owner g1 replaces its own slot cleanly even at cap=2, leaving g2 intact.
	k1Next := k1
	k1Next.Member = "exit-g1-b"
	k1Next.OwnerGeneration = 2
	if got := f5LookupIP(t, root, k1Next, "site.test", false); got != "10.10.0.2" {
		t.Fatalf("g1 switch at cap = %s, want 10.10.0.2", got)
	}
	waitStored(t, root, k2, "site.test")
	if got := f5LookupIP(t, root, k2, "site.test", false); got != "10.20.0.1" {
		t.Fatalf("g2 after g1 switch at cap = %s, want 10.20.0.1", got)
	}
	if disp.queryCount("exit-g2") != 1 || disp.dialCount("exit-g2") != 1 {
		t.Fatalf("g2 was evicted/re-queried during cap test: dials=%d queries=%d", disp.dialCount("exit-g2"), disp.queryCount("exit-g2"))
	}
	if root.ActiveContextCount() != 2 {
		t.Fatalf("ActiveContextCount = %d, want 2", root.ActiveContextCount())
	}

	// Verify distinct Fixed servers do not supersede each other when under cap.
	root.SetMaxContexts(4)
	fA := routing.DNSContextKey{Owner: routing.FlowOwnerKey{Role: routing.FlowOwnerFixed}, Member: "fixed-a", NetworkGeneration: netGen}
	fB := routing.DNSContextKey{Owner: routing.FlowOwnerKey{Role: routing.FlowOwnerFixed}, Member: "fixed-b", NetworkGeneration: netGen}
	_ = f5LookupIP(t, root, fA, "site.test", false)
	_ = f5LookupIP(t, root, fB, "site.test", false)
	if root.ActiveContextCount() != 4 {
		t.Fatalf("two distinct Fixed owners superseded each other: active=%d, want 4", root.ActiveContextCount())
	}
	_ = fmt.Sprintf("verified active=%d", root.ActiveContextCount())
}

// Regression for Round 1 Finding #2: custom-tagged UDP/DoH resolvers must preserve forced egress
// when queried under a policy-group or fixed-exit F5 context (zero default dials), while non-pinned
// lookups keep routing through the resolver's custom inbound tag without forcing an outbound.
func TestF5CustomTaggedResolverAndFixedExitPinEgress(t *testing.T) {
	for _, tc := range []struct {
		name       string
		serverAddr string
	}{
		{"udp_custom_tag", "192.0.2.53"},
		{"doh_custom_tag", "h2c://192.0.2.53:443/dns-query"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			disp := newF5TestDispatcher(func(exit, _ string) controlledDNSAnswer {
				switch exit {
				case "exit-a":
					return controlledDNSAnswer{ip: [4]byte{10, 1, 0, 1}}
				case "exit-b":
					return controlledDNSAnswer{ip: [4]byte{10, 2, 0, 2}}
				default:
					return controlledDNSAnswer{ip: [4]byte{10, 8, 0, 8}}
				}
			})
			instance, err := core.New(&core.Config{})
			common.Must(err)
			common.Must(instance.AddFeature(disp))
			ctx := context.WithValue(context.Background(), core.XrayKey(1), instance)
			cfg := makeF5DNSConfig("dns-root", tc.serverAddr, false)
			cfg.NameServer[0].Tag = "custom-dns-tag"
			root, err := New(ctx, cfg)
			common.Must(err)
			common.Must(root.Start())
			t.Cleanup(func() { _ = root.Close() })

			netGen := internet.PathGeneration()
			g1Key := routing.DNSContextKey{
				Owner:             routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: "g1"},
				Member:            "exit-a",
				OwnerGeneration:   1,
				NetworkGeneration: netGen,
			}
			fixedKey := routing.DNSContextKey{
				Owner:             routing.FlowOwnerKey{Role: routing.FlowOwnerFixed},
				Member:            "exit-b",
				OwnerGeneration:   1,
				NetworkGeneration: netGen,
			}

			if got := f5LookupIP(t, root, g1Key, "g1.test", false); got != "10.1.0.1" {
				t.Fatalf("custom-tag G1 = %s, want 10.1.0.1", got)
			}
			if got := f5LookupIP(t, root, fixedKey, "fixed.test", false); got != "10.2.0.2" {
				t.Fatalf("custom-tag fixed exit-b = %s, want 10.2.0.2", got)
			}
			if disp.dialCount("default") != 0 {
				t.Fatalf("pinned policy/fixed custom-tag lookups leaked %d dials to default", disp.dialCount("default"))
			}
			if disp.dialCount("exit-a") != 1 || disp.dialCount("exit-b") != 1 {
				t.Fatalf("expected 1 dial each on exit-a/exit-b, got exit-a=%d exit-b=%d",
					disp.dialCount("exit-a"), disp.dialCount("exit-b"))
			}

			// Legacy non-pinned lookup keeps routing by the resolver's custom inbound tag.
			ips, _, err := root.LookupIP("plain.test", dns.IPOption{IPv4Enable: true})
			if err != nil || len(ips) != 1 || ips[0].String() != "10.8.0.8" {
				t.Fatalf("legacy non-pinned custom-tag lookup = %v (%v), want 10.8.0.8", ips, err)
			}
			disp.mu.Lock()
			lastCtx := disp.ctxs[len(disp.ctxs)-1]
			disp.mu.Unlock()
			in := session.InboundFromContext(lastCtx)
			if in == nil || in.Tag != "custom-dns-tag" {
				t.Fatalf("legacy non-pinned lookup inbound tag = %v, want custom-dns-tag", in)
			}
			if forced := session.GetForcedOutboundTagFromContext(lastCtx); forced != "" {
				t.Fatalf("legacy non-pinned lookup unexpectedly forced outbound %q", forced)
			}
		})
	}
}

// Two connections of one DNS context look the same name up, and the first is closed before the resolver
// answers. The second is alive and gets the answer.
func TestALookupThatJoinedACancelledOneIsStillAnswered(t *testing.T) {
	disp := newF5TestDispatcher(func(string, string) controlledDNSAnswer { return controlledDNSAnswer{ip: [4]byte{10, 1, 0, 1}} })
	entered, release := make(chan struct{}, 8), make(chan struct{})
	disp.onQuery = func(string, string) {
		entered <- struct{}{}
		<-release
	}
	instance, err := core.New(&core.Config{})
	common.Must(err)
	common.Must(instance.AddFeature(disp))
	root, err := New(context.WithValue(context.Background(), core.XrayKey(1), instance), makeF5DNSConfig("dns-joined", "192.0.2.53", false))
	common.Must(err)
	common.Must(root.Start())
	defer root.Close()
	key := routing.DNSContextKey{
		Owner:  routing.FlowOwnerKey{Role: routing.FlowOwnerRecovery, Balancer: "proxy"},
		Member: "default", OwnerGeneration: 1, NetworkGeneration: internet.PathGeneration(),
	}
	type result struct {
		ips []net.IP
		err error
	}
	ask := func(ctx context.Context) chan result {
		done := make(chan result, 1)
		go func() {
			ips, _, err := root.LookupIPContext(routing.ContextWithDNSContext(ctx, key), "joined.test", dns.IPOption{IPv4Enable: true})
			done <- result{ips, err}
		}()
		return done
	}
	first, closeFirst := context.WithCancel(context.Background())
	defer closeFirst()
	firstDone := ask(first)
	<-entered
	secondDone := ask(context.Background())
	time.Sleep(50 * time.Millisecond) // the second waits for the first's query
	closeFirst()
	if r := <-firstDone; r.err == nil {
		t.Fatalf("setup: the closed connection's lookup gave %v, %v", r.ips, r.err)
	}
	time.Sleep(50 * time.Millisecond)
	close(release) // the resolver answers
	if r := <-secondDone; r.err != nil || len(r.ips) != 1 {
		t.Fatalf("the live connection's lookup gave %v, %v after another connection closed; want 10.1.0.1", r.ips, r.err)
	}
}
