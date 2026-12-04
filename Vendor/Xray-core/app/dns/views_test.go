package dns

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
	"golang.org/x/net/dns/dnsmessage"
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
