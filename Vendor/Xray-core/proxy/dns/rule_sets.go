package dns

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	dns_proto "github.com/xtls/xray-core/common/protocol/dns"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/net/dns/dnsmessage"
)

// Elarni: a core that holds the rules of several tunnels (app/router/rule_sets.go) has this one
// outbound for the DNS queries of the apps under all of them: the rules that lead here, and what
// the platform does to bring the queries in, are the same for every server. What differs is a
// tunnel's settings of it: the resolver the queries it does not answer are sent on to, which
// types those are, and whether AAAA answers are checked against the server's IPv6. And an app's
// resolver keeps one connection here for many queries, over moves. So each query is handled by
// what is in use when it comes: that rule set's DNS, its settings of this outbound and, for a
// query sent on, a connection to its resolver made by its rules.

// settings is what one tunnel sets for this outbound.
type settings struct {
	rewriteServer net.Destination
	rules         []*DNSRule
	checkIPv6     bool
}

func buildRules(config *Config) ([]*DNSRule, error) {
	rules := make([]*DNSRule, 0, len(config.Rule))
	for _, r := range config.Rule {
		rule := &DNSRule{
			action: r.Action,
			qTypes: make([]uint16, 0, len(r.QType)),
			rCode:  dnsmessage.RCode(r.RCode),
		}
		for _, t := range r.QType {
			rule.qTypes = append(rule.qTypes, uint16(t))
		}
		if len(r.Domain) > 0 {
			m, err := geodata.DomainReg.BuildDomainMatcher(r.Domain)
			if err != nil {
				return nil, err
			}
			rule.domains = m
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

// AddRuleSet gives the handler the settings the tunnel of the rule set named name has for it:
// config is this outbound in the configuration that tunnel would have started with. Call it
// before the core starts.
func (h *Handler) AddRuleSet(name string, config *Config) error {
	if name == "" {
		return errors.New("the settings of the tunnel's own rules are the handler's own")
	}
	rules, err := buildRules(config)
	if err != nil {
		return err
	}
	set := &settings{rules: rules, checkIPv6: config.CheckIpv6}
	if config.RewriteServer != nil {
		set.rewriteServer = config.RewriteServer.AsDestination()
	}
	h.setsMu.Lock()
	defer h.setsMu.Unlock()
	if h.sets[name] != nil {
		return errors.New("the rule set ", name, " has its settings")
	}
	if set.checkIPv6 && h.ipv6 == nil {
		if h.newIPv6 == nil {
			return errors.New("the rule set ", name, " checks IPv6, and this handler has no core to check it with")
		}
		// The tunnel's own settings do not ask for the check: it runs for the sets that do.
		h.ipv6, h.ownSkipsIPv6 = h.newIPv6(), true
	}
	sets := make(map[string]*settings, len(h.sets)+1)
	for other, its := range h.sets {
		sets[other] = its
	}
	sets[name] = set
	h.sets = sets
	return nil
}

// fresh returns the context of one query on the connection of flow: what is in use now, where a
// router holds several rule sets.
func (h *Handler) fresh(flow context.Context) context.Context {
	if h.pinner == nil {
		return flow
	}
	return h.pinner.Repin(flow)
}

// settingsOf returns this outbound's settings in the tunnel ctx is routed by.
func (h *Handler) settingsOf(ctx context.Context) *settings {
	if state, ok := routing.PinnedFromContext(ctx).(routing.Pinned); ok && state != nil {
		if name := state.RuleSet(); name != "" {
			h.setsMu.Lock()
			set := h.sets[name]
			h.setsMu.Unlock()
			if set != nil {
				return set
			}
		}
	}
	return &settings{rewriteServer: h.rewriteServer, rules: h.rules, checkIPv6: h.ipv6 != nil && !h.ownSkipsIPv6}
}

// checkedUnder tells the IPv6 check which state of the tunnel the answer it is about to be asked
// of came under. What it found speaks for the server that was in use then: a move forgets it, as
// a new network does, and the answer starts the check of the server moved to.
func (h *Handler) checkedUnder(ctx context.Context) {
	state, ok := routing.PinnedFromContext(ctx).(routing.Pinned)
	if !ok || state == nil {
		return
	}
	// A query that came before the move and is answered after it forgets nothing.
	for move := state.Move(); ; {
		seen := h.checkedMove.Load()
		if move <= seen {
			return
		}
		if h.checkedMove.CompareAndSwap(seen, move) {
			h.ipv6.forget()
			return
		}
	}
}

func (s *settings) apply(qType dnsmessage.Type, domain string) (RuleAction, dnsmessage.RCode) {
	qCode := uint16(qType)
	for _, r := range s.rules {
		if r.Apply(qCode, domain) {
			return r.action, r.rCode
		}
	}
	if qType == dnsmessage.TypeA || qType == dnsmessage.TypeAAAA {
		return RuleAction_Hijack, dnsmessage.RCodeSuccess
	}
	return RuleAction_Return, dnsmessage.RCodeSuccess
}

// resolver is the DNS that answers what ctx asks.
func (h *Handler) resolver(ctx context.Context) dns.Client {
	return dns.FlowClient(ctx, h.client)
}

// upstream is one connection to a resolver that queries are sent on to.
type upstream struct {
	conn   *outboundConn
	writer dns_proto.MessageWriter
}

// upstreams are the connections one connection of an app's resolver has open to resolvers: one
// for each state of the tunnel a query was sent on under. A connection made before a move stays
// until the app's ends, for the replies to the queries sent on it; the oldest goes when there
// are more than upstreamLimit.
type upstreams struct {
	target net.Destination
	dialer internet.Dialer
	// replies gives the reply read from an upstream to the app; ended is told the error that ended
	// the reading of the newest one.
	replies func(*buf.Buffer) error
	ended   func(error)

	mu     sync.Mutex
	open   map[any]*upstream
	order  []any
	closed bool
}

const upstreamLimit = 4

// of returns the connection for the queries of ctx, whose settings are set; it is dialed when
// the first query is written to it.
func (u *upstreams) of(ctx context.Context, set *settings) (*upstream, error) {
	key := routing.PinnedFromContext(ctx)
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil, errors.New("outbound connection closed")
	}
	if up := u.open[key]; up != nil {
		return up, nil
	}
	dest := u.target
	if set.rewriteServer.Network != net.Network_Unknown {
		dest.Network = set.rewriteServer.Network
	}
	if set.rewriteServer.Address != nil {
		dest.Address = set.rewriteServer.Address
	}
	if set.rewriteServer.Port != 0 {
		dest.Port = set.rewriteServer.Port
	}
	errors.LogInfo(ctx, "handling DNS traffic to ", dest)
	conn := &outboundConn{connReady: make(chan struct{}, 1)}
	conn.dialer = func() (stat.Connection, error) { return u.dialer.Dial(ctx, dest) }
	up := &upstream{conn: conn}
	var reader dns_proto.MessageReader
	if dest.Network == net.Network_TCP {
		reader = dns_proto.NewTCPReader(buf.NewReader(conn))
		up.writer = &dns_proto.TCPWriter{Writer: buf.NewWriter(conn)}
	} else {
		reader = &dns_proto.UDPReader{Reader: buf.NewPacketReader(conn)}
		up.writer = &dns_proto.UDPWriter{Writer: buf.NewWriter(conn)}
	}
	if u.open == nil {
		u.open = make(map[any]*upstream)
	}
	u.open[key] = up
	u.order = append(u.order, key)
	if len(u.order) > upstreamLimit {
		oldest := u.order[0]
		u.order = u.order[1:]
		u.open[oldest].conn.Close()
		delete(u.open, oldest)
	}
	go u.read(key, up, reader)
	return up, nil
}

// read gives the app what up answers. The newest connection ends the app's with it, as the one
// connection there was did; an older one, of a state the tunnel has left, just ends.
func (u *upstreams) read(key any, up *upstream, reader dns_proto.MessageReader) {
	// The reader takes its 64 KiB scratch on the first read, and most flows are answered here and never dial.
	if _, open := <-up.conn.connReady; !open {
		return
	}
	for {
		b, err := reader.ReadMessage()
		if err == nil {
			err = u.replies(b)
		}
		if err != nil {
			u.mu.Lock()
			newest := !u.closed && len(u.order) > 0 && u.order[len(u.order)-1] == key
			u.mu.Unlock()
			if newest {
				u.ended(err)
			} else {
				up.conn.Close()
			}
			return
		}
	}
}

func (u *upstreams) close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.closed = true
	for _, up := range u.open {
		up.conn.Close()
	}
}

// RemoveRuleSet takes back the settings of the rule set named name: of one that could not be
// installed, and routes nothing.
func (h *Handler) RemoveRuleSet(name string) {
	h.setsMu.Lock()
	defer h.setsMu.Unlock()
	if h.sets[name] == nil {
		return
	}
	sets := make(map[string]*settings, len(h.sets))
	for other, its := range h.sets {
		if other != name {
			sets[other] = its
		}
	}
	h.sets = sets
}
