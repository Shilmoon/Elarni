package dns

import (
	"context"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
)

// Elarni: a core that holds the rules of several tunnels (app/router/rule_sets.go) holds a DNS
// for each, as each tunnel would have started with its own: its name servers, their caches and
// connections, its static hosts and its strategy. Nothing is shared between two of them, not
// the cache of a name server both name either: by another rule set the same name server is
// reached by another path, and may answer otherwise. What one of them sends, the queries to its
// name servers, is routed by its own rule set (routing.ContextWithRuleSet), in use or not.
//
// The core's DNS feature is the one of the tunnel's own rules. It holds the others, starts and
// closes them, and answers for all where the core asks about its DNS as a whole.

// NewView makes the DNS of the rule set named name, from the DNS section its tunnel would have
// started with. It starts and ends with s.
func (s *DNS) NewView(name string, config *Config) (*DNS, error) {
	if s.parent != nil {
		return nil, errors.New("the DNS of a rule set has none of its own")
	}
	if name == "" {
		return nil, errors.New("the DNS of a rule set is named as the set")
	}
	if config.Script != "" {
		return nil, errors.New("a DNS script answers by itself: it has no rule sets")
	}
	s.Lock()
	defer s.Unlock()
	if s.closed {
		return nil, errors.New("the DNS is closed")
	}
	if s.views[name] != nil {
		return nil, errors.New("the rule set ", name, " has its DNS")
	}
	view, err := New(routing.ContextWithRuleSet(s.ctx, name), config)
	if err != nil {
		return nil, err
	}
	view.parent = s
	for _, client := range view.clients {
		// The fake addresses are the tunnel's (one pool for all its rule sets): a tunnel without
		// them has left such a name server with nothing to answer with.
		if fake, ok := client.server.(*FakeDNSServer); ok && fake.fakeDNSEngine == nil {
			view.Close()
			return nil, errors.New("the DNS of the rule set ", name, " gives fake addresses, and the tunnel has no FakeDNS")
		}
	}
	if s.started {
		if err := view.Start(); err != nil {
			view.Close()
			return nil, err
		}
	}
	if s.views == nil {
		s.views = make(map[string]*DNS)
	}
	s.views[name] = view
	return view, nil
}

// every is s with the DNS of every rule set it holds.
func (s *DNS) every() []*DNS {
	s.Lock()
	defer s.Unlock()
	all := make([]*DNS, 0, 1+len(s.views))
	all = append(all, s)
	for _, view := range s.views {
		all = append(all, view)
	}
	return all
}

// standby is a DNS for the lookups a server that stands by is checked with.
type standby struct{ *DNS }

// LookupIP implements dns.Client. The answer is given to no app: it is not recorded as one.
func (s standby) LookupIP(domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	return s.lookupIP(domain, option, false)
}

// Standby returns s for the lookups made to check a server that stands by while another is in
// use: they ask what s asks and answer as it does, and their answers are not recorded as given
// to an app (answers.go), which got none of them.
func (s *DNS) Standby() dns.Client { return standby{s} }

// unbound tells that ctx carries no rule set: a DNS made without one is the tunnel's own.
func unbound(ctx context.Context) bool {
	_, bound := routing.RuleSetFromContext(ctx)
	return !bound
}

// PathMoved implements dns.PathMover: the queries of this DNS, the tunnel's own or one rule set's, go by
// another server from now. Its connections to its name servers were made through the server before:
// they are retired as after a change of the network (nameserver.go), so new queries go by the server
// the traffic goes by, and the queries on their way are still answered.
func (s *DNS) PathMoved() {
	for _, client := range s.clients {
		if server, ok := client.server.(interface{ retire(time.Duration) }); ok {
			server.retire(pathChangeGrace)
		}
	}
}

// DropView closes and forgets the DNS of the rule set named name: of one that could not be
// installed, and routes nothing.
func (s *DNS) DropView(name string) {
	s.Lock()
	view := s.views[name]
	delete(s.views, name)
	s.Unlock()
	if view != nil {
		view.Close()
	}
}
