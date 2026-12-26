package main

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	features_dns "github.com/xtls/xray-core/app/dns/types"
	"golang.org/x/net/dns/dnsmessage"
)

// Elarni: System DNS in the Windows VPN worker (windows_system_dns.go). The decisions have no
// build tag, so these tests run on every platform; the Windows calls are faked.

var lanServer = netip.MustParseAddr("192.0.2.53")

// Block traffic without VPN and Include all networks protect every route.
var killSwitch = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

// A network whose DNS Windows sends in plaintext, as every setting read shows.
func plainFacts() windowsDNSFacts {
	return windowsDNSFacts{index: 7, servers: []netip.Addr{lanServer}, native: true}
}

func TestWindowsDecidesPlaintextOnlyWhenEverySettingShowsIt(t *testing.T) {
	linkLocal := netip.MustParseAddr("fe80::1").WithZone("7")
	cases := []struct {
		name  string
		edit  func(*windowsDNSFacts)
		plain bool
	}{
		{"every setting read shows plaintext", func(*windowsDNSFacts) {}, true},
		{"the policy allows encryption the servers do not offer", func(f *windowsDNSFacts) { f.policy = 2 }, true},
		{"the policy prohibits encryption", func(f *windowsDNSFacts) { f.policy = 1 }, true},
		{"a setting could not be read", func(f *windowsDNSFacts) { f.unread = true }, false},
		{"the policy requires encryption", func(f *windowsDNSFacts) { f.policy = 3 }, false},
		{"the policy has a value not known", func(f *windowsDNSFacts) { f.policy = 4 }, false},
		{"a server has an encryption entry", func(f *windowsDNSFacts) { f.encryptedServers = []netip.Addr{lanServer} }, false},
		{"a link-local server has an encryption entry", func(f *windowsDNSFacts) {
			f.servers = append(f.servers, linkLocal)
			f.encryptedServers = []netip.Addr{netip.MustParseAddr("fe80::1")}
		}, false},
		{"the network has an encrypted DNS setting of its own", func(f *windowsDNSFacts) { f.interfaceEncryption = true }, false},
		{"discovery can upgrade the servers", func(f *windowsDNSFacts) { f.discovery = true }, false},
		{"the network has no servers", func(f *windowsDNSFacts) { f.servers = nil }, false},
	}
	for _, c := range cases {
		facts := plainFacts()
		c.edit(&facts)
		if got := facts.plaintext(); got != c.plain {
			t.Errorf("%s: plaintext %v, want %v", c.name, got, c.plain)
		}
	}
}

func TestWindowsSystemDNSChoosesHowToAsk(t *testing.T) {
	encrypted := func(f *windowsDNSFacts) { f.encryptedServers = []netip.Addr{lanServer} }
	cases := []struct {
		name   string
		edit   func(*windowsDNSFacts)
		domain string
		route  windowsDNSRoute
		reason string
	}{
		{"plaintext: the network's servers over the worker's sockets", func(*windowsDNSFacts) {}, "nas.home.arpa", routeServers, ""},
		{"plaintext with protected routes: the guard lets the worker out", func(f *windowsDNSFacts) { f.protected = killSwitch }, "nas.home.arpa", routeServers, ""},
		{"a name under a name rule: Windows' own resolver", func(f *windowsDNSFacts) { f.rules = []string{".home.arpa"} }, "nas.home.arpa", routeNative, ""},
		{"a name outside the name rules stays on the servers", func(f *windowsDNSFacts) { f.rules = []string{".corp.example"} }, "nas.home.arpa", routeServers, ""},
		{"encrypted: Windows' own resolver", encrypted, "nas.home.arpa", routeNative, ""},
		{"encrypted with protected routes: unavailable", func(f *windowsDNSFacts) { encrypted(f); f.protected = killSwitch }, "nas.home.arpa", routeNone, systemDNSEncryptedProtected},
		{"encrypted, every server in a protected route: unavailable", func(f *windowsDNSFacts) {
			encrypted(f)
			f.protected = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		}, "nas.home.arpa", routeNone, systemDNSEncryptedProtected},
		{"encrypted, the server outside the protected routes: Windows' own resolver", func(f *windowsDNSFacts) {
			encrypted(f)
			f.protected = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
		}, "nas.home.arpa", routeNative, ""},
		{"encrypted, one server of two outside the protected routes: Windows' own resolver", func(f *windowsDNSFacts) {
			f.servers = append(f.servers, netip.MustParseAddr("203.0.113.53"))
			f.unread = true
			f.protected = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		}, "nas.home.arpa", routeNative, ""},
		{"encrypted, a link-local server in a protected route: unavailable", func(f *windowsDNSFacts) {
			f.servers = []netip.Addr{netip.MustParseAddr("fe80::1").WithZone("7")}
			f.unread = true
			f.protected = []netip.Prefix{netip.MustParsePrefix("fe80::/10")}
		}, "nas.home.arpa", routeNone, systemDNSEncryptedProtected},
		{"encrypted without DnsQueryRaw: unavailable", func(f *windowsDNSFacts) { encrypted(f); f.native = false }, "nas.home.arpa", routeNone, systemDNSEncryptedNoNative},
		{"an unread setting counts as encrypted", func(f *windowsDNSFacts) { f.unread = true; f.protected = killSwitch }, "nas.home.arpa", routeNone, systemDNSEncryptedProtected},
		{"no physical network", func(f *windowsDNSFacts) { f.index = 0 }, "nas.home.arpa", routeNone, systemDNSNoNetwork},
		{"a network without servers", func(f *windowsDNSFacts) { f.servers = nil }, "nas.home.arpa", routeNone, systemDNSNoNetwork},
	}
	for _, c := range cases {
		facts := plainFacts()
		c.edit(&facts)
		route, reason := facts.route(c.domain)
		if route != c.route || reason != c.reason {
			t.Errorf("%s: route %v (%q), want %v (%q)", c.name, route, reason, c.route, c.reason)
		}
	}
}

func TestNameRulesCoverTheirNamespaces(t *testing.T) {
	cases := []struct {
		rules  []string
		domain string
		covers bool
	}{
		{[]string{".corp.example"}, "git.corp.example", true},
		{[]string{".corp.example"}, "corp.example", true},
		{[]string{".Corp.Example."}, "GIT.corp.example.", true},
		{[]string{".corp.example"}, "notcorp.example", false},
		{[]string{"host.corp.example"}, "host.corp.example", true},
		// Wider than Windows' exact match: wider only ever sends a name to Windows' own resolver.
		{[]string{"host.corp.example"}, "a.host.corp.example", true},
		{[]string{"."}, "nas.home.arpa", true},
		{[]string{"*.corp.example"}, "nas.home.arpa", true},
		{[]string{".corp.example", ".lan"}, "nas.home.arpa", false},
		{nil, "nas.home.arpa", false},
	}
	for _, c := range cases {
		if got := nameRuleCovers(c.rules, c.domain); got != c.covers {
			t.Errorf("%v covers %q: %v, want %v", c.rules, c.domain, got, c.covers)
		}
	}
}

// fakeWindowsDNS stands for Windows: the facts it reads, DnsQueryRaw and the network's servers.
type fakeWindowsDNS struct {
	mu          sync.Mutex
	facts       windowsDNSFacts
	reads       int
	now         time.Time
	native      func(ctx context.Context) ([]byte, error)
	nativeAsked atomic.Int32
	serverAsked atomic.Int32
	serverIndex uint32 // the interface the last server resolver was opened on
	// The sockets a question for the servers opened, and what happens after its first (a silent
	// first server, an answer cut short): the question then opens one more.
	sockets       atomic.Int32
	betweenSocket func()
	opened        int
	closed        int
	registered    []features_dns.SystemResolver
	removed       int
}

func (w *fakeWindowsDNS) systemDNS() *windowsSystemDNS {
	return &windowsSystemDNS{
		read: func() windowsDNSFacts {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.reads++
			return w.facts
		},
		native: func(ctx context.Context, query []byte, index uint32, _ string) ([]byte, error) {
			w.nativeAsked.Add(1)
			if index != 7 {
				return nil, errors.New("asked off the physical network")
			}
			if w.native != nil {
				return w.native(ctx)
			}
			return answerFor(query, [4]byte{198, 51, 100, 13}), nil
		},
		servers: func(index uint32, servers []netip.Addr, check func() error) (features_dns.SystemResolver, func(), error) {
			w.mu.Lock()
			w.opened++
			w.serverIndex = index
			w.mu.Unlock()
			var closed atomic.Bool
			return exchangeFunc(func(_ context.Context, query []byte) ([]byte, error) {
					// Each socket is prepared by the control, which asks check first.
					if err := check(); err != nil {
						return nil, err
					}
					w.sockets.Add(1)
					w.serverAsked.Add(1)
					if w.betweenSocket != nil {
						w.betweenSocket()
						if check() == nil {
							w.sockets.Add(1)
						}
						// The first socket's answer comes late, after the second was refused: as
						// the real resolver, only one closed meanwhile no longer gives it.
						if closed.Load() {
							return nil, errors.New("the resolver was closed")
						}
					}
					return answerFor(query, [4]byte{198, 51, 100, 11}), nil
				}), func() {
					closed.Store(true)
					w.mu.Lock()
					w.closed++
					w.mu.Unlock()
				}, nil
		},
		register: func(r features_dns.SystemResolver) func() {
			w.mu.Lock()
			w.registered = append(w.registered, r)
			w.mu.Unlock()
			return func() {
				w.mu.Lock()
				w.removed++
				w.mu.Unlock()
			}
		},
		now: func() time.Time {
			w.mu.Lock()
			defer w.mu.Unlock()
			return w.now
		},
		ttl: 5 * time.Second,
	}
}

func (w *fakeWindowsDNS) current(t *testing.T) features_dns.SystemResolver {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.registered) == 0 {
		t.Fatal("no resolver registered")
	}
	return w.registered[len(w.registered)-1]
}

func (w *fakeWindowsDNS) set(edit func(*windowsDNSFacts), later time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	edit(&w.facts)
	w.now = w.now.Add(later)
}

type exchangeFunc func(context.Context, []byte) ([]byte, error)

func (f exchangeFunc) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	return f(ctx, query)
}

func windowsQuery(t *testing.T, name string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x5151, RecursionDesired: true})
	b.StartQuestions()
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	query, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return query
}

func answerFor(query []byte, a [4]byte) []byte {
	var p dnsmessage.Parser
	header, err := p.Start(query)
	if err != nil {
		return nil
	}
	question, err := p.Question()
	if err != nil {
		return nil
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, RecursionAvailable: true})
	b.StartQuestions()
	b.Question(question)
	b.StartAnswers()
	b.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: a})
	reply, _ := b.Finish()
	return reply
}

func answeredA(t *testing.T, reply []byte) [4]byte {
	t.Helper()
	var p dnsmessage.Parser
	if _, err := p.Start(reply); err != nil {
		t.Fatal(err)
	}
	p.SkipAllQuestions()
	answer, err := p.AnswerHeader()
	if err != nil {
		t.Fatal(err)
	}
	a, err := p.AResource()
	if err != nil || answer.Type != dnsmessage.TypeA {
		t.Fatal(err)
	}
	return a.A
}

func exchangeWindows(t *testing.T, r features_dns.SystemResolver, name string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return r.Exchange(ctx, windowsQuery(t, name))
}

func TestWindowsSystemDNSAsksTheNetworksServersWhenWindowsWouldSendPlaintext(t *testing.T) {
	w := &fakeWindowsDNS{facts: plainFacts()}
	stop := w.systemDNS().start()
	defer stop()
	reply, err := exchangeWindows(t, w.current(t), "nas.home.arpa.")
	if err != nil || answeredA(t, reply) != [4]byte{198, 51, 100, 11} {
		t.Fatalf("got %v", err)
	}
	if w.serverAsked.Load() != 1 || w.nativeAsked.Load() != 0 {
		t.Fatalf("servers asked %d, Windows asked %d", w.serverAsked.Load(), w.nativeAsked.Load())
	}
	// Bound to P, whatever route another adapter has to the server.
	if w.serverIndex != 7 {
		t.Fatalf("the servers are asked on interface %d", w.serverIndex)
	}
}

// When Windows encrypts the network's DNS, the network's servers are never asked in plaintext,
// even when Windows' own resolver fails (the guard, a server down): the profile's chain answers.
func TestWindowsSystemDNSNeverSendsPlaintextWhenWindowsEncrypts(t *testing.T) {
	w := &fakeWindowsDNS{facts: plainFacts()}
	w.facts.encryptedServers = []netip.Addr{lanServer}
	w.native = func(context.Context) ([]byte, error) { return nil, errors.New("DNS server failure") }
	stop := w.systemDNS().start()
	defer stop()
	if _, err := exchangeWindows(t, w.current(t), "nas.home.arpa."); err == nil {
		t.Fatal("answered although Windows' resolver failed")
	}
	if w.nativeAsked.Load() != 1 || w.serverAsked.Load() != 0 || w.opened != 0 {
		t.Fatalf("Windows asked %d, servers asked %d, server resolvers opened %d", w.nativeAsked.Load(), w.serverAsked.Load(), w.opened)
	}
	w.native = nil
	reply, err := exchangeWindows(t, w.current(t), "nas.home.arpa.")
	if err != nil || answeredA(t, reply) != [4]byte{198, 51, 100, 13} {
		t.Fatalf("got %v", err)
	}
}

func TestWindowsSystemDNSAsksNothingWhereItIsUnavailable(t *testing.T) {
	w := &fakeWindowsDNS{facts: plainFacts()}
	w.facts.encryptedServers = []netip.Addr{lanServer}
	w.facts.protected = killSwitch
	s := w.systemDNS()
	stop := s.start()
	defer stop()
	if _, err := exchangeWindows(t, w.current(t), "nas.home.arpa."); err == nil {
		t.Fatal("answered where System DNS is unavailable")
	}
	if w.nativeAsked.Load() != 0 || w.serverAsked.Load() != 0 {
		t.Fatalf("Windows asked %d, servers asked %d", w.nativeAsked.Load(), w.serverAsked.Load())
	}
	if got := s.unavailable(0); got != systemDNSEncryptedProtected {
		t.Fatalf("reported %q", got)
	}
}

// Windows' resolver that never answers ends with the caller's time.
func TestWindowsSystemDNSEndsWithTheCallersTime(t *testing.T) {
	w := &fakeWindowsDNS{facts: plainFacts()}
	w.facts.interfaceEncryption = true
	w.native = func(ctx context.Context) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	stop := w.systemDNS().start()
	defer stop()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	if _, err := w.current(t).Exchange(ctx, windowsQuery(t, "nas.home.arpa.")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("took %v", elapsed)
	}
}

// Nothing tells the worker that the network's DNS settings changed. Before each plaintext question
// it reads them again, so encryption turned on a moment ago sends nothing more in plaintext; Windows'
// own resolver reads them at most once per TTL. A change registers a new resolver, so the core drops
// what the one it replaced still answers. The replaced one answers nothing more.
func TestWindowsSystemDNSFollowsChangedSettings(t *testing.T) {
	w := &fakeWindowsDNS{facts: plainFacts()}
	stop := w.systemDNS().start()
	defer stop()
	first := w.current(t)
	if _, err := exchangeWindows(t, first, "nas.home.arpa."); err != nil {
		t.Fatal(err)
	}
	w.set(func(f *windowsDNSFacts) { f.encryptedServers = []netip.Addr{lanServer} }, time.Second)
	if _, err := exchangeWindows(t, first, "nas.home.arpa."); !errors.Is(err, errSystemDNSChanged) {
		t.Fatalf("the replaced configuration gave %v", err)
	}
	if w.serverAsked.Load() != 1 {
		t.Fatalf("asked the servers in plaintext %d times after encryption was turned on", w.serverAsked.Load())
	}
	second := w.current(t)
	if second == first || w.closed != 1 {
		t.Fatalf("no new resolver after the change (server resolvers closed: %d)", w.closed)
	}
	reads := w.reads
	for range 2 {
		reply, err := exchangeWindows(t, second, "nas.home.arpa.")
		if err != nil || answeredA(t, reply) != [4]byte{198, 51, 100, 13} {
			t.Fatalf("got %v", err)
		}
	}
	if w.reads != reads {
		t.Fatalf("Windows' own resolver read the settings %d times within the TTL", w.reads-reads)
	}
	if _, err := exchangeWindows(t, first, "nas.home.arpa."); !errors.Is(err, errSystemDNSChanged) || w.serverAsked.Load() != 1 {
		t.Fatalf("the replaced configuration answered: %v", err)
	}
	// The same settings read again change nothing.
	w.set(func(*windowsDNSFacts) {}, 5*time.Second)
	if _, err := exchangeWindows(t, second, "nas.home.arpa."); err != nil || len(w.registered) != 2 {
		t.Fatalf("got %v with %d resolvers registered", err, len(w.registered))
	}
}

// One question for the servers may open more than one socket: the next server when the first is
// silent, TCP for an answer cut short. Each is opened only while the settings read then are those
// the resolver was registered for: encryption turned on, or P's index now naming another adapter,
// after the first socket sends nothing more in plaintext. The refused socket replaces the resolver
// at once, so the first socket's answer, coming late, is not given either.
func TestWindowsSystemDNSReadsTheSettingsBeforeEachPlaintextSocket(t *testing.T) {
	for name, change := range map[string]func(*windowsDNSFacts){
		"encryption turned on":            func(f *windowsDNSFacts) { f.encryptedServers = []netip.Addr{lanServer} },
		"the index names another adapter": func(f *windowsDNSFacts) { f.adapter = "{another}" },
		"the adapter went away":           func(f *windowsDNSFacts) { f.unread = true },
	} {
		w := &fakeWindowsDNS{facts: plainFacts()}
		stop := w.systemDNS().start()
		first := w.current(t)
		w.betweenSocket = func() { w.set(change, 0) }
		if reply, err := exchangeWindows(t, first, "nas.home.arpa."); err == nil {
			t.Errorf("%s: the question was answered after the change: %v", name, reply)
		}
		if got := w.sockets.Load(); got != 1 {
			t.Errorf("%s: %d sockets opened, want only the one before the change", name, got)
		}
		if w.current(t) == first || w.closed != 1 {
			t.Errorf("%s: the refused socket left the resolver in place (server resolvers closed: %d)", name, w.closed)
		}
		stop()
	}
}

func TestWindowsSystemDNSFollowsTheNetwork(t *testing.T) {
	w := &fakeWindowsDNS{facts: plainFacts()}
	s := w.systemDNS()
	stop := s.start()
	defer stop()
	first := w.current(t)
	w.set(func(f *windowsDNSFacts) { f.index = 9; f.servers = []netip.Addr{netip.MustParseAddr("198.51.100.1")} }, 0)
	s.refresh()
	if w.current(t) == first || w.closed != 1 {
		t.Fatal("the network change kept the resolver")
	}
	w.set(func(f *windowsDNSFacts) { f.index = 0 }, 0)
	if got := s.unavailable(0); got != systemDNSNoNetwork {
		t.Fatalf("reported %q", got)
	}
}

// Another Wi-Fi on the same adapter whose DNS server has the same address is another network: the
// resolver and its answers go, before the tick notices the move too.
func TestWindowsSystemDNSDropsTheAnswersOfANetworkLeftOnTheSameAdapter(t *testing.T) {
	w := &fakeWindowsDNS{facts: plainFacts()}
	s := w.systemDNS()
	stop := s.start()
	defer stop()
	first := w.current(t)
	w.set(func(f *windowsDNSFacts) { f.path++ }, 0)
	if _, err := exchangeWindows(t, first, "nas.home.arpa."); !errors.Is(err, errSystemDNSChanged) || w.serverAsked.Load() != 0 {
		t.Fatalf("the network left answered: %v", err)
	}
	second := w.current(t)
	if second == first || w.closed != 1 {
		t.Fatal("the move kept the resolver")
	}
	w.set(func(f *windowsDNSFacts) { f.path++ }, 0)
	s.refresh()
	if w.current(t) == second || w.closed != 2 {
		t.Fatal("the move kept the resolver")
	}
}

// Every setting read decides how a name is asked, so each one's change gives another resolver.
func TestEveryWindowsDNSSettingIsInTheSignature(t *testing.T) {
	base := plainFacts().signature()
	for name, edit := range map[string]func(*windowsDNSFacts){
		"interface":            func(f *windowsDNSFacts) { f.index = 9 },
		"adapter":              func(f *windowsDNSFacts) { f.adapter = "{another}" },
		"servers":              func(f *windowsDNSFacts) { f.servers = []netip.Addr{netip.MustParseAddr("192.0.2.54")} },
		"unread":               func(f *windowsDNSFacts) { f.unread = true },
		"policy":               func(f *windowsDNSFacts) { f.policy = 2 },
		"encryption entries":   func(f *windowsDNSFacts) { f.encryptedServers = []netip.Addr{netip.MustParseAddr("192.0.2.99")} },
		"interface encryption": func(f *windowsDNSFacts) { f.interfaceEncryption = true },
		"discovery":            func(f *windowsDNSFacts) { f.discovery = true },
		"name rules":           func(f *windowsDNSFacts) { f.rules = []string{".corp.example"} },
		"native":               func(f *windowsDNSFacts) { f.native = false },
		"protected routes":     func(f *windowsDNSFacts) { f.protected = killSwitch },
		"path":                 func(f *windowsDNSFacts) { f.path = 1 },
	} {
		facts := plainFacts()
		edit(&facts)
		if facts.signature() == base {
			t.Errorf("a change of %s keeps the signature", name)
		}
	}
}

func TestStoppedWindowsSystemDNSIsRemoved(t *testing.T) {
	w := &fakeWindowsDNS{facts: plainFacts()}
	stop := w.systemDNS().start()
	first := w.current(t)
	stop()
	if w.removed != 1 || w.closed != 1 {
		t.Fatalf("removed %d, server resolvers closed %d", w.removed, w.closed)
	}
	w.set(func(f *windowsDNSFacts) { f.index = 9 }, time.Minute)
	if _, err := exchangeWindows(t, first, "nas.home.arpa."); err == nil || len(w.registered) != 1 {
		t.Fatalf("a stopped resolver answered (%v) or registered again (%d)", err, len(w.registered))
	}
}
